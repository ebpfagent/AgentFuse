"""Verify deferred supervisor exit while a descendant remains active."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from runtime_smoke import BIN, OBJ, ROOT, control, eventually


def main():
    uid, gid = int(os.environ.get('SUDO_UID', '0')), int(os.environ.get('SUDO_GID', '0'))
    if os.geteuid() != 0 or not uid or not gid:
        raise SystemExit('Run using sudo from a non-root Linux account.')
    task = 'shutdown-' + uuid.uuid4().hex[:12]
    cg = Path('/sys/fs/cgroup/agentfuse') / task
    endpoint = Path('/run/agentfuse') / (task + '.sock')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, tempfile.TemporaryFile(mode='w+') as log:
        receiver.bind(('127.0.0.1', 0))
        worker = [sys.executable, str(ROOT / 'tests/runtime_smoke.py'), '--worker', 'manual', str(receiver.getsockname()[1])]
        # The task leader exits immediately; its descendants generate finite traffic.
        code = 'import subprocess; subprocess.Popen(' + repr(worker) + ')'
        proc = subprocess.Popen([str(BIN), 'run', task, str(OBJ), '1000000000', '60000', str(uid), str(gid), '--', sys.executable, '-c', code], stdout=log, stderr=log)
        try:
            def ready():
                if proc.poll() is not None:
                    raise RuntimeError('supervisor exited before readiness')
                return endpoint.exists()
            eventually(ready)
            eventually(lambda: control(task, 'status')['leader_exited'])
            eventually(lambda: control(task, 'status')['allowed_bytes'] > 0)
            assert control(task, 'trip')['blocked']
            before = control(task, 'status')['dropped_packets']
            proc.send_signal(signal.SIGTERM)
            eventually(lambda: control(task, 'status')['shutdown_pending'])
            proc.send_signal(signal.SIGINT)
            eventually(lambda: control(task, 'status')['dropped_packets'] > before)
            state = control(task, 'status')
            assert state['blocked'] and state['leader_exited'] and proc.poll() is None
            proc.wait(timeout=12)
            assert proc.returncode == 0
            assert not endpoint.exists() and not cg.exists(), 'resources not cleaned up'
        except BaseException:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=15)
    print('PASS deferred_shutdown', flush=True)


if __name__ == '__main__':
    main()
