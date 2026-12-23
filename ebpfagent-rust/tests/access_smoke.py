"""Verify delegated identity, task binding and administrative isolation."""
import json
import os
from pathlib import Path
import pwd
import signal
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from runtime_smoke import BIN, OBJ, control, eventually, confirmed, BLOCK, ALLOW

CLIENT = '''import json,socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.settimeout(2)
try:
 s.connect(sys.argv[1]);s.sendall(sys.argv[2].encode()+b'\\n')
 data=s.makefile('rb').readline(4096)
 print(data.decode().strip())
except (PermissionError,ConnectionResetError):
 print('DENIED')
'''


def request(endpoint, uid, gid, frame):
    def identity():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    text = frame if isinstance(frame, str) else json.dumps(frame)
    p = subprocess.run([sys.executable, '-c', CLIENT, str(endpoint), text],
                       preexec_fn=identity, capture_output=True, text=True, timeout=4)
    if p.returncode:
        raise RuntimeError(p.stderr)
    result = p.stdout.strip()
    return json.loads(result) if result.startswith('{') else result


def check_probe(task, ctl, uid, gid, binding, caps):
    # The controller account may not have access to the developer's home.
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "task"
        shutil.copyfile(BIN, binary)
        binary.chmod(0o755)
        Path(tmp).chmod(0o711)

        def probe(user, group, *args):
            return subprocess.run([binary, "probe", task, *args], user=user,
                                  group=group, extra_groups=[], capture_output=True,
                                  text=True, timeout=4)

        result = probe(ctl.pw_uid, ctl.pw_gid)
        assert result.returncode == 0, result.stderr
        config = json.loads(result.stdout)
        expected = {key: binding[key] for key in
                    ("control_socket", "target", "control_version", "control_peer_uid")}
        expected["freeze_on_trip"] = "ensure_target_frozen" in caps
        assert config == expected
        yaml = probe(ctl.pw_uid, ctl.pw_gid, "--yaml")
        assert yaml.returncode == 0, yaml.stderr
        fields = [line.split(": ", 1) for line in yaml.stdout.splitlines()]
        assert {k: json.loads(v) for k, v in fields} == expected
        net = probe(ctl.pw_uid, ctl.pw_gid, "--network-only", "--yaml")
        assert net.returncode == 0, net.stderr
        fields = [line.split(": ", 1) for line in net.stdout.splitlines()]
        assert {k: json.loads(v) for k, v in fields} == dict(expected, freeze_on_trip=False)
        assert probe(ctl.pw_uid, ctl.pw_gid, "--network-only", "--network-only").returncode != 0
        denied = probe(uid, gid)
        assert denied.returncode != 0 and not denied.stdout
        print("PASS control_probe", flush=True)


def main():
    uid, gid = int(os.environ.get('SUDO_UID', '0')), int(os.environ.get('SUDO_GID', '0'))
    if os.geteuid() != 0 or not uid or not gid:
        raise SystemExit('Run using sudo from a non-root Linux account.')
    ctl = pwd.getpwnam('nobody')
    assert ctl.pw_uid not in (0, uid), 'test requires distinct controller and task users'
    task = 'access-' + uuid.uuid4().hex[:12]
    endpoint = Path('/run/agentfuse-control') / task / 'control.sock'
    env = dict(os.environ, AGENTFUSE_CONTROL_UID=str(ctl.pw_uid))
    def frame(target, actions=None):
        f = {'schema_version': 2, 'target': target, 'type': 'capabilities',
             'command_id': 'probe', 'deadline': (datetime.now(timezone.utc)+timedelta(seconds=3)).isoformat().replace('+00:00','Z')}
        if actions:
            phase = 'resume' if actions == [ALLOW] else 'block'
            f.update(type='ensure', actions=actions, command_id='access/'+phase+'/'+'+'.join(actions))
        return f
    with tempfile.TemporaryFile(mode='w+') as log:
        proc = subprocess.Popen([str(BIN), 'run', task, str(OBJ), '1000000000', '60000', str(uid), str(gid), '--', '/bin/sleep', '12'], env=env, stdout=log, stderr=log)
        try:
            eventually(lambda: endpoint.exists())
            binding = control(task, 'status')['binding']
            assert binding['target'] == task and binding['task_uid'] == uid
            assert binding['control_uid'] == ctl.pw_uid and binding['control_socket'] == str(endpoint)
            assert binding['cgroup_inode'] == Path(binding['cgroup']).stat().st_ino
            assert endpoint.stat().st_uid == ctl.pw_uid and endpoint.stat().st_mode & 0o777 == 0o600
            assert endpoint.parent.stat().st_mode & 0o777 == 0o700
            send = lambda f: request(endpoint, ctl.pw_uid, ctl.pw_gid, f)
            caps = send(frame(task))['capabilities']
            assert BLOCK in caps
            check_probe(task, ctl, uid, gid, binding, caps)
            assert not control(task, 'status')['blocked']
            assert request(endpoint, uid, gid, frame(task)) == 'DENIED'
            wrong = send(frame('wrong-target', [BLOCK]))
            assert not isinstance(wrong, dict) or not confirmed(wrong)
            assert not control(task, 'status')['blocked']
            assert send('trip') in ('', 'DENIED')
            assert not control(task, 'status')['blocked']
            assert confirmed(send(frame(task, [BLOCK])))
            assert control(task, 'status')['blocked']
            assert send('resume') in ('', 'DENIED')
            assert control(task, 'status')['blocked']
            assert confirmed(send(frame(task, [ALLOW])))
            assert not control(task, 'status')['blocked']
            # 监督程序保留查询接口，收到停止信号后等待任务自然结束。
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=16)
            assert proc.returncode == 0 and not endpoint.exists() and not endpoint.parent.exists()
        except BaseException:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=16)
    print('PASS delegated_access', flush=True)


if __name__ == '__main__':
    main()
