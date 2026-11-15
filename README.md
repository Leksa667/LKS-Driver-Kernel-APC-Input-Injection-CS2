# LKS Kernel Driver

LKS Kernel Driver is a Windows x64 research driver that demonstrates communication between a kernel component and a companion user-mode client through a shared ring buffer.

The current source is configured to locate `cs2.exe`, map a shared-memory region into the target process, receive runtime data from user mode, select a target thread, and queue APC-based mouse movement requests.

> [!WARNING]
> This project is provided for controlled research and educational use only. Test it exclusively on systems and software that you own or are explicitly authorized to assess. Do not use it to bypass anti-cheat systems, security controls, or third-party software protections.

## Features

- Windows x64 kernel driver
- Manual-map compatible entry point
- Target-process lookup by executable name
- Shared kernel/user memory region
- Lock-free circular message buffer
- Runtime offset storage
- Target-thread selection
- APC-based mouse movement dispatch
- Dynamic lookup of `NtUserSendInput`
- Companion user-mode communication





## Project Structure

```text
LKS/
├── Lks_KernelDriver/
│   ├── main.cpp
│   ├── xor_string.hpp
│   └── ...
├── Lks_UM/
│   └── ...
└── README.md
```

## Requirements

- Windows 10 or Windows 11 x64
- Visual Studio 2022
- Windows Driver Kit
- Windows SDK
- C++ desktop-development workload
- A compatible build of kdmapper
- Administrator privileges
- A disposable virtual machine or dedicated test computer

## Building

1. Open the solution in Visual Studio 2022.
2. Select the `Release` configuration.
3. Select the `x64` platform.
4. Build the kernel-driver project.
5. Build the companion user-mode project.
6. Locate the generated `.sys` and user-mode executable in their respective output directories.

## Loading with kdmapper

The driver is intended to be manually mapped with kdmapper rather than installed as a Windows service.

The configured target process must already be running before the driver is mapped, because the driver searches for the process during initialization.

Example:

```powershell
kdmapper.exe Lks_KernelDriver.sys
```

Run the command from an elevated terminal.

The exact command-line syntax may differ depending on the kdmapper version or fork being used. Follow the documentation included with your own kdmapper build.

Because the driver is manually mapped:

- `sc create` is not used.
- `sc start` is not used.
- Test-signing mode is not required by the driver workflow.
- A normal Service Control Manager unload path is not available.
- Rebooting the test machine is the safest way to fully reset the environment.

## Runtime Order

1. Start the configured target process.
2. Map `Lks_KernelDriver.sys` with kdmapper.
3. Start the companion user-mode client.
4. Let the client locate the shared-memory address.
5. Send the target-thread identifier.
6. Send supported commands through the ring buffer.
7. Reboot the test environment after completing the session.

## How It Works

### Target-Process Lookup

During initialization, the driver calls `ZwQuerySystemInformation` with `SystemProcessInformation` and searches for the configured executable name.

The current source uses:

```cpp
#define TARGET_PROCESS EW(L"cs2.exe")
```

The process must exist before the driver is mapped. If the process cannot be found, initialization fails.

### Shared Memory

The driver allocates a `0x1000`-byte contiguous kernel buffer and initializes it with the following signature:

```cpp
#define SHARED_SIGNATURE 0x4C4B535F
```

The allocation is described by an MDL and mapped into the target process as user-accessible memory.

The shared-memory structure contains:

```cpp
typedef struct _SHARED_MEMORY {
    ULONG          Signature;
    volatile LONG  WriteIndex;
    volatile LONG  ReadIndex;
    UCHAR          Data[SHARED_MEMORY_SIZE - 12];
} SHARED_MEMORY, *PSHARED_MEMORY;
```

The kernel polling thread reads commands from the circular data buffer.

### Shared-Memory Address

The mapped user address is written into an implementation-specific reserved location inside the target process parameters.

The companion user-mode client must use the exact same layout and retrieval method as the kernel source.

This mechanism is undocumented and may change between Windows versions.

### Ring Buffer

The ring buffer uses monotonic read and write indices.

Writers:

1. Check available capacity.
2. Copy the message into the circular data area.
3. Execute a memory barrier.
4. Advance `WriteIndex`.

Readers:

1. Calculate the number of available bytes.
2. Copy data from the circular area.
3. Execute a memory barrier.
4. Advance `ReadIndex`.

Both components must use identical structure packing, field sizes, signatures, and message formats.

## Message Protocol

The driver currently defines these message types:

| Name | Value | Purpose |
|---|---:|---|
| `MSG_TYPE_OFFSET` | `0x01` | Store a named runtime offset |
| `MSG_TYPE_TEXT` | `0x02` | Reserved in the current source |
| `MSG_TYPE_MOUSE_MOVE` | `0x04` | Queue relative mouse movement |
| `MSG_TYPE_TARGET_THREAD` | `0x05` | Select the target thread |

All multi-byte values use the native little-endian format on Windows x64.

### Offset Message

```text
Byte 0      Message type: 0x01
Byte 1      Module-name length
Bytes ...   Module name
Next byte   Offset-name length
Bytes ...   Offset name
Last 4      Offset value
```

Offsets are stored in a fixed table:

```cpp
#define MAX_OFFSET_ENTRIES 2048
#define MAX_OFFSET_NAME    64
```

### Target-Thread Message

```text
Byte 0      Message type: 0x05
Bytes 1-8   Thread identifier
```

The driver resolves the identifier with `PsLookupThreadByThreadId` and stores the resulting thread object.

### Mouse-Movement Message

```text
Byte 0      Message type: 0x04
Bytes 1-4   Signed delta X
Bytes 5-8   Signed delta Y
```

The driver creates a kernel APC containing the requested movement values and queues it to the selected target thread.

## APC Dispatch

The driver dynamically searches the loaded Win32k modules for `NtUserSendInput`.

The search order is:

```text
win32kfull.sys
win32kbase.sys
win32k.sys
```

A mouse request is accepted only when:

- `NtUserSendInput` was resolved.
- A target thread was selected.
- The target process is still running.
- APC allocation succeeds.
- `KeInsertQueueApc` accepts the APC.

APC delivery depends on the state of the selected thread. Successfully queuing an APC does not guarantee immediate execution.

## Debug Output

The driver writes diagnostic messages through `DbgPrint`.

Useful events include:

- Target process found or missing
- Shared-memory setup status
- Kernel and user virtual addresses
- `NtUserSendInput` lookup result
- Target-thread lookup result
- Mouse command values
- APC queue result
- Polling-thread creation result

Use WinDbg or another kernel-debug output viewer in a controlled test environment.

## Important Notes

### Manual Mapping

A manually mapped driver does not always receive the same initialization environment as a normally installed driver.

The mapper must invoke the configured entry point correctly.

### Process Lifetime

The target process must remain alive while shared memory and thread references are active.

Unexpected process termination can invalidate mappings and internal state.

### Cleanup

The source contains cleanup logic for:

- Target-thread references
- Polling-thread state
- User shared-memory mapping
- MDL allocation
- Contiguous kernel allocation
- Target-process reference

Manual mapping can make unload behavior unreliable. Reboot the test machine after development sessions.

### Windows Compatibility

The driver uses undocumented or implementation-specific behavior, including:

- Internal process structures
- Reserved process-parameter fields
- Win32k export parsing
- APC behavior
- Kernel module enumeration

Compatibility is not guaranteed across Windows releases or security configurations.

## Known Limitations

- Windows x64 only
- Target executable is hard-coded in the current source
- Target process must exist before mapping
- Shared-memory location is implementation-specific
- Message parsing expects matching client-side structures
- APC execution depends on the selected thread
- No standard device object or IOCTL interface
- No Service Control Manager installation
- No guaranteed manual unload path
- Windows updates may break internal assumptions
- Incorrect use can cause a system crash

## Troubleshooting

### Target process not found

Make sure the configured executable is already running before mapping the driver.

### Shared-memory setup failed

Check:

- Target-process lifetime
- MDL allocation
- User-mode mapping
- Windows memory-protection configuration
- Kernel debugger output

### Client cannot find shared memory

Confirm that:

- The client uses the exact same structure offsets.
- The target process parameters are valid.
- The mapped address was written successfully.
- The shared signature equals `0x4C4B535F`.

### Target thread cannot be selected

Confirm that:

- The thread identifier is valid.
- The thread belongs to the expected process.
- The thread still exists.
- The client sends an 8-byte identifier on x64.

### Mouse request is not executed

Confirm that:

- A valid target thread was selected.
- `NtUserSendInput` was resolved.
- The target process is still running.
- The APC was successfully queued.
- The selected thread is able to receive and execute the APC.

## Development Recommendations

- Test inside a virtual machine.
- Keep kernel debugging enabled.
- Validate every message length before reading fields.
- Add strict ring-buffer corruption checks.
- Synchronize cleanup with the polling thread.
- Avoid relying on fixed undocumented offsets when possible.
- Test each supported Windows build separately.
- Never test on a production machine.

## Disclaimer

This repository is supplied as-is, without warranty of any kind.

The author is not responsible for:

- System instability
- Bug checks
- Data loss
- Account restrictions
- Security-product alerts
- Improper use
- Violations of third-party terms

Use this project only for lawful, authorized research.
