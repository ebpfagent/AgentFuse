"""Verify kernel process identity across threads and pidfd-based exit reporting."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
WORKER='''import os,sys,time,threading,socket
sys.stdin.readline()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
 sock.connect(("127.0.0.1", 44443))
f=os.open('/dev/null',os.O_WRONLY)
def work():
 for _ in range(20):
  os.write(f,b'x'*17);time.sleep(.05)
threads=[threading.Thread(target=work) for _ in range(2)]
for t in threads:t.start()
for t in threads:t.join()
for _ in range(20):
 os.write(f,b'y'*19);time.sleep(.05)
os.close(f)
'''

def main():
    uid=int(os.environ.get('SUDO_UID','0'));gid=int(os.environ.get('SUDO_GID','0'))
    if os.geteuid()!=0 or not uid:
        raise SystemExit('Run using sudo from a non-root Linux account.')
    def identity():
        os.setgroups([]);os.setgid(gid);os.setuid(uid)
    with tempfile.TemporaryFile(mode='w+') as output, tempfile.TemporaryFile(mode='w+') as errors:
        worker=subprocess.Popen([sys.executable,'-c',WORKER],stdin=subprocess.PIPE,preexec_fn=identity,text=True)
        collector=None
        try:
            stat=Path(f'/proc/{worker.pid}/stat').read_text().rsplit(') ',1)[1].split()
            ticks=int(stat[19]);hz=os.sysconf('SC_CLK_TCK')
            collector=subprocess.Popen([str(ROOT/'target/release/agentfuse-collector'),str(ROOT/'target/bpfel-unknown-none/release/agentfuse-ebpf'),'--pid',str(worker.pid),'--action','log',"--api-ports","44443","--max-events","1"],stdout=output,stderr=errors)
            deadline=time.monotonic()+10
            while True:
                errors.seek(0);log=errors.read()
                if collector.poll() is not None:raise AssertionError(log)
                if 'collector_ready' in log:break
                if time.monotonic()>deadline:raise AssertionError('collector readiness timeout: '+log)
                time.sleep(.05)
            worker.stdin.write('start\n');worker.stdin.flush();worker.stdin.close()
            worker.wait(timeout=10);assert worker.returncode==0
            collector.wait(timeout=5);assert collector.returncode==0
            output.seek(0);rows=[json.loads(x) for x in output if x.strip()]
            events=[x for x in rows if x['kind']=='process_event']
            exits=[x for x in rows if x['kind']=='process_exit']
            assert events and len(exits)==1
            assert rows[-1] == exits[0]
            assert {row["stream_id"] for row in rows} == {exits[0]["stream_id"]}
            assert [row["sequence"] for row in rows] == list(range(1, len(rows)+1))
            alerts = [row for row in rows if row["kind"] == "fuse_triggered"]
            assert alerts and alerts[0]["sequence"] < events[-1]["sequence"]
            keys={(e['boot_id'],e['tgid'],e['process_start_boottime_ns']) for e in events}
            assert len(keys)==1 and next(iter(keys))[1]==worker.pid
            assert next(iter(keys))[2]//(1_000_000_000//hz)==ticks
            assert len({e['tid'] for e in events})>=3
            thread_exit=[e for e in events if e['event_type']=='thread_exit' and e['tid']!=worker.pid]
            assert thread_exit, 'thread exit event missing'
            assert any(e['event_type']=='write_enter' and e['event_monotonic_ns']>thread_exit[0]['event_monotonic_ns'] for e in events)
            assert exits[0]['source']=='pidfd' and exits[0]['process_start_boottime_ns']==next(iter(keys))[2]
            assert all(e['cgroup_id']>0 for e in events)
            errors.seek(0)
            diagnostics = [json.loads(line) for line in errors if line.startswith('{')]
            summaries = [d for d in diagnostics if d.get('event') == 'collector_summary']
            assert len(summaries) == 1
            summary = summaries[0]
            assert summary['reason'] == 'process_exit' and summary['stream_id'] == exits[0]['stream_id']
            assert summary['target_hits'] >= summary['start_reads'] >= summary['start_matches'] >= len(events)
            assert summary['emitted'] == len(events)
            assert summary['invalid_frames'] == summary['identity_rejected'] == 0
            assert summary['ring_drops'] == 0, summary
            print(json.dumps(summary), flush=True)
            print('PASS process_identity',flush=True)
        except BaseException:
            errors.seek(0);print(errors.read(),file=sys.stderr);raise
        finally:
            if worker.poll() is None:worker.terminate();worker.wait(timeout=5)
            if collector is not None and collector.poll() is None:collector.terminate();collector.wait(timeout=5)

if __name__=='__main__':main()
