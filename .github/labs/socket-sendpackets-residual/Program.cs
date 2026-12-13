using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

internal static class Program
{
    private static readonly JsonSerializerOptions s_json = new() { WriteIndented = true };
    private static readonly byte[] s_marker = [0x41, 0x52, 0x47, 0x53, 0x2D, 0x43, 0x41, 0x4E, 0x41, 0x52, 0x59, 0x2D, 0x31, 0x32, 0x33, 0x34];

    public static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("Windows is required.");
            return 3;
        }

        string mode = args.Length > 0 ? args[0] : "all";
        string output = args.Length > 1 ? args[1] : Path.Combine(Environment.CurrentDirectory, "result.json");
        int iterations = args.Length > 2 && int.TryParse(args[2], out int parsed) ? parsed : 12;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!);

        var envelope = new Dictionary<string, object?>
        {
            ["capturedUtc"] = DateTimeOffset.UtcNow,
            ["mode"] = mode,
            ["iterations"] = iterations,
            ["os"] = RuntimeInformation.OSDescription,
            ["processArchitecture"] = RuntimeInformation.ProcessArchitecture.ToString(),
            ["frameworkDescription"] = RuntimeInformation.FrameworkDescription,
            ["environmentVersion"] = Environment.Version.ToString(),
            ["socketsAssembly"] = GetAssemblyIdentity(typeof(Socket).Assembly),
            ["runtimeAssembly"] = GetAssemblyIdentity(typeof(object).Assembly),
            ["processPath"] = Environment.ProcessPath,
        };

        try
        {
            if (mode is "buffer" or "all")
            {
                envelope["bufferListMatrix"] = await RunBufferListMatrixAsync(iterations);
            }

            if (mode is "setup" or "all")
            {
                envelope["setupExceptionMatrix"] = await RunSetupExceptionMatrixAsync(Math.Max(3, iterations / 2));
            }

            envelope["completed"] = true;
        }
        catch (Exception ex)
        {
            envelope["completed"] = false;
            envelope["fatalException"] = ex.ToString();
        }

        string json = JsonSerializer.Serialize(envelope, s_json);
        File.WriteAllText(output, json + Environment.NewLine);
        Console.WriteLine(json);
        return 0;
    }

    private static object GetAssemblyIdentity(Assembly assembly)
    {
        string location = assembly.Location;
        return new
        {
            assembly.FullName,
            Location = location,
            Sha256 = File.Exists(location) ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(location))).ToLowerInvariant() : null,
            InformationalVersion = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion,
            FileVersion = assembly.GetCustomAttribute<AssemblyFileVersionAttribute>()?.Version,
        };
    }

    private static async Task<object> RunBufferListMatrixAsync(int iterations)
    {
        var baseline = new List<object>();
        var trigger = new List<object>();
        var freshArgs = new List<object>();

        for (int i = 0; i < iterations; i++)
        {
            baseline.Add(await RunBufferListCaseAsync("baseline-no-sendpackets", disturbWithSendPackets: false, useFreshReceiveArgs: false));
            trigger.Add(await RunBufferListCaseAsync("trigger-same-args", disturbWithSendPackets: true, useFreshReceiveArgs: false));
            freshArgs.Add(await RunBufferListCaseAsync("control-fresh-receive-args", disturbWithSendPackets: true, useFreshReceiveArgs: true));
        }

        return new
        {
            Baseline = SummarizeBufferCases(baseline),
            Trigger = SummarizeBufferCases(trigger),
            FreshArgsControl = SummarizeBufferCases(freshArgs),
            Rows = new { baseline, trigger, freshArgs },
        };
    }

    private static object SummarizeBufferCases(List<object> rows)
    {
        var typed = rows.Cast<BufferCaseResult>().ToArray();
        return new
        {
            Count = typed.Length,
            Completed = typed.Count(x => x.Completed),
            BufferCorrect = typed.Count(x => x.BufferCorrect),
            BufferIncorrect = typed.Count(x => x.Completed && !x.BufferCorrect),
            BufferMoved = typed.Count(x => x.BufferMoved),
            OldLocationContainsMarker = typed.Count(x => x.OldLocationContainsMarker),
            Exceptions = typed.Count(x => x.Exception is not null),
        };
    }

    private static async Task<BufferCaseResult> RunBufferListCaseAsync(string label, bool disturbWithSendPackets, bool useFreshReceiveArgs)
    {
        using Socket listener = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        listener.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
        listener.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        listener.Listen(1);
        int port = ((IPEndPoint)listener.LocalEndPoint!).Port;

        Task<Socket> acceptTask = listener.AcceptAsync().AsTask();
        using Socket client = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        await client.ConnectAsync(new IPEndPoint(IPAddress.IPv6Loopback, port));
        using Socket server = await acceptTask;

        Task echoTask = Task.Run(async () =>
        {
            byte[] incoming = new byte[s_marker.Length];
            int received = 0;
            while (received < incoming.Length)
            {
                int n = await server.ReceiveAsync(incoming.AsMemory(received), SocketFlags.None);
                if (n == 0) throw new EndOfStreamException("Client closed before marker arrived.");
                received += n;
            }

            int sent = 0;
            while (sent < incoming.Length)
            {
                sent += await server.SendAsync(incoming.AsMemory(sent), SocketFlags.None);
            }
        });

        byte[] receiveBuffer = AllocateAfterGarbage(64);
        Array.Fill(receiveBuffer, (byte)0xCC);
        var list = new List<ArraySegment<byte>> { new(receiveBuffer) };
        using SocketAsyncEventArgs originalArgs = new();
        using EventWaitHandle originalCompleted = new(false, EventResetMode.ManualReset);
        originalArgs.Completed += (_, _) => originalCompleted.Set();
        originalArgs.BufferList = list;

        nint addressBefore = GetArrayDataAddress(receiveBuffer);
        nint addressAfterSend = addressBefore;
        nint addressAfterGc = addressBefore;
        nint addressBeforeReceive = addressBefore;
        byte[]? oldLocationBytes = null;
        int oldReadError = 0;
        string? exception = null;
        int bytesTransferred = -1;
        SocketError socketError = SocketError.SocketError;

        try
        {
            if (disturbWithSendPackets)
            {
                originalArgs.SendPacketsElements = [new SendPacketsElement(s_marker)];
                ExecuteSaea(() => client.SendPacketsAsync(originalArgs), originalCompleted, "SendPacketsAsync");
            }
            else
            {
                int sent = 0;
                while (sent < s_marker.Length)
                {
                    sent += await client.SendAsync(s_marker.AsMemory(sent), SocketFlags.None);
                }
            }

            addressAfterSend = GetArrayDataAddress(receiveBuffer);
            ForceCompactingGc();
            addressAfterGc = GetArrayDataAddress(receiveBuffer);

            if (useFreshReceiveArgs)
            {
                using SocketAsyncEventArgs receiveArgs = new();
                using EventWaitHandle receiveCompleted = new(false, EventResetMode.ManualReset);
                receiveArgs.Completed += (_, _) => receiveCompleted.Set();
                receiveArgs.BufferList = list;
                addressBeforeReceive = GetArrayDataAddress(receiveBuffer);
                ExecuteSaea(() => client.ReceiveAsync(receiveArgs), receiveCompleted, "ReceiveAsync");
                bytesTransferred = receiveArgs.BytesTransferred;
                socketError = receiveArgs.SocketError;
            }
            else
            {
                originalCompleted.Reset();
                addressBeforeReceive = GetArrayDataAddress(receiveBuffer);
                ExecuteSaea(() => client.ReceiveAsync(originalArgs), originalCompleted, "ReceiveAsync");
                bytesTransferred = originalArgs.BytesTransferred;
                socketError = originalArgs.SocketError;
            }

            await echoTask.WaitAsync(TimeSpan.FromSeconds(15));
            oldLocationBytes = ReadCurrentProcessMemory(addressBefore, receiveBuffer.Length, out oldReadError);
        }
        catch (Exception ex)
        {
            exception = ex.ToString();
        }

        bool bufferCorrect = receiveBuffer.AsSpan(0, s_marker.Length).SequenceEqual(s_marker);
        bool oldLocationContainsMarker = oldLocationBytes is not null && oldLocationBytes.AsSpan().IndexOf(s_marker) >= 0;
        return new BufferCaseResult(
            label,
            exception is null,
            bufferCorrect,
            addressBefore != addressBeforeReceive,
            oldLocationContainsMarker,
            Hex(addressBefore),
            Hex(addressAfterSend),
            Hex(addressAfterGc),
            Hex(addressBeforeReceive),
            bytesTransferred,
            socketError.ToString(),
            Convert.ToHexString(receiveBuffer).ToLowerInvariant(),
            oldLocationBytes is null ? null : Convert.ToHexString(oldLocationBytes).ToLowerInvariant(),
            oldReadError,
            exception);
    }

    private static async Task<object> RunSetupExceptionMatrixAsync(int iterations)
    {
        var rows = new List<object>();
        for (int i = 0; i < iterations; i++)
        {
            rows.Add(await RunSetupExceptionCaseAsync(i));
        }

        var typed = rows.Cast<SetupCaseResult>().ToArray();
        return new
        {
            Count = typed.Length,
            ExceptionObserved = typed.Count(x => x.ExceptionObserved),
            RetainedBeforeDispose = typed.Count(x => x.RetainedBeforeDispose),
            ExclusiveOpenFailedBeforeDispose = typed.Count(x => !x.ExclusiveOpenBeforeDispose),
            RetainedAfterDispose = typed.Count(x => x.RetainedAfterDispose),
            ExclusiveOpenFailedAfterDispose = typed.Count(x => !x.ExclusiveOpenAfterDispose),
            Rows = rows,
        };
    }

    private static async Task<SetupCaseResult> RunSetupExceptionCaseAsync(int iteration)
    {
        using Socket listener = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        listener.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
        listener.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        listener.Listen(1);
        int port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        Task<Socket> acceptTask = listener.AcceptAsync().AsTask();
        using Socket client = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        await client.ConnectAsync(new IPEndPoint(IPAddress.IPv6Loopback, port));
        using Socket server = await acceptTask;

        string file = Path.Combine(Path.GetTempPath(), $"sendpackets-{Environment.ProcessId}-{iteration}-{Guid.NewGuid():N}.bin");
        File.WriteAllBytes(file, s_marker);

        using NativeMemoryManager retained = new(32);
        NativeMemoryManager throwing = new(32);
        throwing.Dispose();
        SocketAsyncEventArgs saea = new();
        string? exception = null;
        bool exceptionObserved = false;
        bool retainedBeforeDispose;
        bool retainedAfterDispose;
        bool exclusiveBefore;
        bool exclusiveAfter;

        try
        {
            saea.SendPacketsElements =
            [
                new SendPacketsElement(retained.Memory),
                new SendPacketsElement(throwing.Memory),
                new SendPacketsElement(file),
            ];

            try
            {
                _ = client.SendPacketsAsync(saea);
            }
            catch (Exception ex)
            {
                exceptionObserved = true;
                exception = ex.GetType().FullName + ": " + ex.Message;
            }

            retainedBeforeDispose = retained.IsRetained;
            exclusiveBefore = CanOpenExclusive(file);
            saea.Dispose();
            ForceCompactingGc();
            retainedAfterDispose = retained.IsRetained;
            exclusiveAfter = CanOpenExclusive(file);
        }
        finally
        {
            saea.Dispose();
            throwing.Dispose();
            try { File.Delete(file); } catch { }
        }

        return new SetupCaseResult(
            iteration,
            exceptionObserved,
            retainedBeforeDispose,
            exclusiveBefore,
            retainedAfterDispose,
            exclusiveAfter,
            exception);
    }

    private static bool CanOpenExclusive(string path)
    {
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static void ExecuteSaea(Func<bool> operation, EventWaitHandle completed, string name)
    {
        completed.Reset();
        bool pending = operation();
        if (pending && !completed.WaitOne(TimeSpan.FromSeconds(15)))
        {
            throw new TimeoutException($"{name} timed out.");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static byte[] AllocateAfterGarbage(int size)
    {
        object[] garbage = new object[20_000];
        for (int i = 0; i < garbage.Length; i++)
        {
            garbage[i] = new byte[32];
        }

        byte[] result = new byte[size];
        GC.KeepAlive(garbage);
        return result;
    }

    private static void ForceCompactingGc()
    {
        for (int i = 0; i < 3; i++)
        {
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
        }
    }

    private static nint GetArrayDataAddress(byte[] array)
    {
        GCHandle handle = GCHandle.Alloc(array, GCHandleType.Pinned);
        try { return handle.AddrOfPinnedObject(); }
        finally { handle.Free(); }
    }

    private static byte[]? ReadCurrentProcessMemory(nint address, int length, out int error)
    {
        byte[] bytes = new byte[length];
        if (ReadProcessMemory(GetCurrentProcess(), address, bytes, (nuint)bytes.Length, out nuint read) && read == (nuint)bytes.Length)
        {
            error = 0;
            return bytes;
        }

        error = Marshal.GetLastPInvokeError();
        return null;
    }

    private static string Hex(nint value) => $"0x{(nuint)value:x}";

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReadProcessMemory(nint process, nint address, [Out] byte[] buffer, nuint size, out nuint bytesRead);

    private sealed record BufferCaseResult(
        string Label,
        bool Completed,
        bool BufferCorrect,
        bool BufferMoved,
        bool OldLocationContainsMarker,
        string AddressBefore,
        string AddressAfterSend,
        string AddressAfterGc,
        string AddressBeforeReceive,
        int BytesTransferred,
        string SocketError,
        string ReceiveBufferHex,
        string? OldLocationHex,
        int OldLocationReadError,
        string? Exception);

    private sealed record SetupCaseResult(
        int Iteration,
        bool ExceptionObserved,
        bool RetainedBeforeDispose,
        bool ExclusiveOpenBeforeDispose,
        bool RetainedAfterDispose,
        bool ExclusiveOpenAfterDispose,
        string? Exception);
}

internal sealed class NativeMemoryManager : MemoryManager<byte>
{
    private readonly int _length;
    private nint _ptr;
    private int _retainedCount;
    private bool _disposed;

    public NativeMemoryManager(int length)
    {
        _length = length;
        _ptr = Marshal.AllocHGlobal(length);
    }

    public bool IsRetained
    {
        get { lock (this) { return _retainedCount > 0; } }
    }

    public override Memory<byte> Memory => CreateMemory(_length);
    public override unsafe Span<byte> GetSpan() => new((void*)_ptr, _length);

    public override unsafe MemoryHandle Pin(int elementIndex = 0)
    {
        if ((uint)elementIndex > (uint)_length) throw new ArgumentOutOfRangeException(nameof(elementIndex));
        lock (this)
        {
            if (_retainedCount == 0 && _disposed) throw new ObjectDisposedException(nameof(NativeMemoryManager));
            _retainedCount++;
        }
        return new MemoryHandle((void*)((byte*)_ptr + elementIndex), default, this);
    }

    public override void Unpin()
    {
        lock (this)
        {
            if (_retainedCount > 0 && --_retainedCount == 0 && _disposed)
            {
                Marshal.FreeHGlobal(_ptr);
                _ptr = 0;
            }
        }
    }

    protected override void Dispose(bool disposing)
    {
        lock (this)
        {
            _disposed = true;
            if (_retainedCount == 0 && _ptr != 0)
            {
                Marshal.FreeHGlobal(_ptr);
                _ptr = 0;
            }
        }
    }
}
