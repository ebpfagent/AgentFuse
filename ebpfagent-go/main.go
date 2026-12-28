package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/alert"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/pipeline"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/rl_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/safety_handle"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/repo/maprepo"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "wallet" {
		if err := runWallet(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}

	// 加载配置
	cfg, err := settings.LoadConfig("config/config.yml")
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	// Surface a broken stdout pipe as a counted write failure.
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runStream(ctx, cfg, os.Stdin); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

// Poll before reading so cancellation also interrupts an idle stdin pipe.
// ReadBatches buffers the input, so polling is per buffer refill.
type streamFile struct {
	ctx context.Context
	f   *os.File
}

// WithReadContext binds a copy to the scanner's lifetime. Poll observes
// cancellation even if the usage pipe is idle and its writer stays open.
func (r streamFile) WithReadContext(ctx context.Context) io.Reader {
	r.ctx = ctx
	return r
}

func (r streamFile) wait(events int16) error {
	fds := []unix.PollFd{{Fd: int32(r.f.Fd()), Events: events}}
	for r.ctx.Err() == nil {
		n, err := unix.Poll(fds, 100)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
	}
	return r.ctx.Err()
}

func (r streamFile) Read(b []byte) (int, error) {
	if err := r.wait(unix.POLLIN); err != nil {
		return 0, err
	}
	return r.f.Read(b)
}

// Only the alert worker writes stdout. Keep each pipe write within Linux
// PIPE_BUF so an unconsumed stdout can be interrupted between writes.
func (r streamFile) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		if err := r.wait(unix.POLLOUT); err != nil {
			return written, err
		}
		n, err := r.f.Write(b[:min(len(b), 4096)])
		written += n
		if err != nil {
			return written, err
		}
		b = b[n:]
	}
	return written, nil
}

func runStream(ctx context.Context, cfg *settings.Config, input *os.File) error {
	return analyzeStream(ctx, cfg, input, nil)
}

func analyzeStream(ctx context.Context, cfg *settings.Config, input *os.File, onAlert func(*model.AggregatedEvent, solution.DetectionResult)) error {
	bindings, err := model.NewTaskBindings(cfg.TaskBindings)
	if err != nil {
		return err
	}
	minSev := parseSeverity(cfg.Allow.MinAlertSeverity)
	mapper := maprepo.NewWithTTL(time.Duration(cfg.Agent.CleanupMinutes) * time.Minute)
	defer mapper.Shutdown(context.Background())
	opt := cfg.Pipeline
	v2 := opt.Protocol == "jsonl_v2"
	if !v2 {
		log.Println("当前协议未提供 read/write/ptrace，停用 IO 频率、进程内存读写与 ptrace 规则。openat 只表示打开尝试，路径缺失仅统计证据不足。旧版身份仅有 Comm 和 PID，无法区分复用。")
	} else {
		log.Println("v2 安全规则按事件检查 path；缺少可用路径时计入对应规则的 Insufficient，不推断文件目标。网络仅统计端口，未提供 TLS 正文。")
	}
	// Both protocols use the same rules. A missing field affects one event,
	// never the registration of an entire class of detectors.
	solvers := []solution.Solver{
		safety_handle.NewDealShell(cfg.Allow.ShellProcesses),
		safety_handle.NewPreloadDetect(),
		safety_handle.NewPrivilegeEsc(),
		safety_handle.NewProcAccess(),
		safety_handle.NewSudoOver(cfg.Allow.PackageManagers),
		safety_handle.NewSensitiveFile(),
		safety_handle.NewWorkspaceViolation(cfg.Allow.Workspace, cfg.Allow.TempDirs, cfg.Allow.AllowedDeleters),
	}

	// 逻辑检测器
	silence := rl_handle.NewPrematureTermDetector(mapper, cfg.Allow.SilenceThresholdSec)
	network := rl_handle.NewNetWorker(&cfg.Detect)
	operations := rl_handle.NewRepeatedOperation(&cfg.Detect)
	dealers := []solution.Dealwith{network, operations,
		silence,
	}

	var ioRequests *rl_handle.IOWaste
	if v2 {
		ioRequests = rl_handle.NewIOWaste(&cfg.Detect)
		dealers = append(dealers, ioRequests)
	}
	if !v2 && cfg.Pipeline.PromptContext {
		dealers = append(dealers, rl_handle.NewGoalAnchor(mapper, cfg.Allow.MaxDeviations), rl_handle.NewInfoVerifier(mapper))
	}
	for _, d := range dealers {
		if err := d.Init(ctx); err != nil {
			return fmt.Errorf("初始化检测器失败: %w", err)
		}
	}
	var parseErrors uint64
	lines := pipeline.LineReader{OnError: func(n uint64, err error) {
		parseErrors++
		if parseErrors <= 4 || parseErrors&(parseErrors-1) == 0 {
			log.Printf("输入错误 line=%d reason=%v total=%d", n, err, parseErrors)
		}
	}}
	printer := alert.New(alert.Options{Writer: streamFile{ctx, os.Stdout}, JSON: opt.LogFormat == "json", QueueSize: opt.LogQueue, MaxStates: opt.AlertStates, Cooldown: opt.Cooldown, Recovery: opt.Recovery})
	pipe := pipeline.New(mapper, printer, solvers, dealers, minSev, opt.Workers, opt.PromptContext, pipeline.Options{TaskBindings: bindings, OnAlert: onAlert, TombstoneTTL: opt.TombstoneTTL, MaxTombstones: opt.MaxTombstones, MaxStreams: opt.MaxStreams, IdleTTL: time.Duration(cfg.Agent.CleanupMinutes) * time.Minute, Health: opt.Health, ReservedPercent: opt.ReservedPercent, QueueSize: opt.QueueSize, Timeout: opt.Timeout})
	report := func() {
		if v2 {
			log.Printf("协议 %+v 进程 %+v 采集流 %+v IO窗口 %+v", lines.Stats(), pipe.Lifecycle(), pipe.Streams(), ioRequests.Stats())
		}
		log.Printf("管线状态 %+v 日志状态 %+v 调度 %+v", pipe.Stats(), printer.Stats(), pipe.Schedule())
		log.Printf("检测器健康 %+v 系统窗口 %+v 网络窗口 %+v", pipe.Health(), operations.Stats(), network.Stats())
	}
	monitor, stopMonitor := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		var last pipeline.Stats
		var ticks int
		for {
			select {
			case <-monitor.Done():
				return
			case now := <-tick.C:
				ticks++
				if v2 {
					pipe.Maintain()
				}
				s := pipe.Stats()
				if ticks%10 == 0 || s.Backpressure != last.Backpressure || s.Queue > 0 || s.Failed != last.Failed || printer.Stats().Failures != 0 {
					report()
				}
				last = s
				silence.CheckEvent(now, func(e model.AggregatedEvent, r solution.DetectionResult) {
					if r.Severity >= minSev {
						if e.V2 != nil {
							e.V2.TaskStatus = bindings.Verify(e.V2, now)
						}
						printer.PrintResult(monitor, &e, r)
					}
				})
			}
		}
	})
	log.Printf("已启动，分片数=%d 总队列容量=%d", opt.Workers, opt.QueueSize)
	read := pipeline.ReadBatches
	if v2 {
		read = lines.Read
	}
	err = read(ctx, streamFile{ctx, input}, opt.MaxEventBytes, func(e model.AggregatedEvent) error { return pipe.Submit(ctx, e) })
	pipe.Close()
	stopMonitor()
	wg.Wait()
	printer.Close()
	report()
	if err != nil {
		return fmt.Errorf("事件输入终止: %w", err)
	}
	if printer.Stats().Failures > 0 {
		return errors.New("告警输出失败")
	}
	return ctx.Err()
}

// 从配置字符串解析严重度阈值
func parseSeverity(s string) solution.Severity {
	switch s {
	case "info":
		return solution.SevInfo
	case "low":
		return solution.SevLow
	case "medium":
		return solution.SevMedium
	case "high":
		return solution.SevHigh
	case "critical":
		return solution.SevCritical
	default:
		return solution.SevLow
	}
}
