# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep ART startup diagnostics available while a child is still running."""
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


def _copy(reader, log):
    data = bytearray()
    with reader:
        while chunk := reader.read(65536):
            log.write(chunk)
            log.flush()
            data.extend(chunk)
    return data.decode(errors="replace").replace("\r\n", "\n").replace("\r", "\n")


@contextmanager
def _capture(pool, log):
    read_fd, write_fd = os.pipe()
    with os.fdopen(write_fd, "wb") as writer:
        output = pool.submit(_copy, os.fdopen(read_fd, "rb", buffering=0), log)
        yield writer, output


def run_logged(command, path, *, timeout, **kwargs):
    """Tee both streams to one log; keep them separate for VM assertions."""
    start = time.monotonic()
    with open(path, "wb") as log, ThreadPoolExecutor(max_workers=2) as pool:
        with _capture(pool, log) as (out, stdout), _capture(pool, log) as (err, stderr):
            try:
                result = subprocess.run(command, stdout=out, stderr=err,
                                        timeout=timeout, **kwargs)
                status = f"exited {result.returncode}"
            except subprocess.TimeoutExpired as exc:
                # run() has killed and waited for the child. Preserve any
                # additional bytes supplied with the timeout as well.
                for data in (exc.output, exc.stderr):
                    if data:
                        log.write(data)
                result = subprocess.CompletedProcess(command, 124)
                status = "timed out"
        # Closing the parent's write ends lets both readers drain to EOF.
        result.stdout = stdout.result()
        result.stderr = stderr.result()
        message = f"{os.path.basename(command[0])} {status} after {time.monotonic() - start:.2f} s"
        log.write(f"\n{message}\n".encode())
    print(result.stdout)
    print(result.stderr)
    print(message)
    return result
