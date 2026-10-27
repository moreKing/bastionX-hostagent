package cron

import (
	"fmt"
	"host-agent/logger"
	"time"

	"github.com/go-co-op/gocron/v2"
)

// 定时任务管理器
type sTimer struct {
	cron gocron.Scheduler
}

var corn *sTimer

func init() {
	logger.Info("创建注册定时器完成")
	corn = New()
}

func New() *sTimer {

	// 加载时区
	location, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		panic(err)
	}

	s, err := gocron.NewScheduler(
		gocron.WithLocation(location),
	)
	timer := &sTimer{
		cron: s,
	}
	if err != nil {
		logger.Error("无法创建定时器")
		panic(err)
	}

	//开始运行定时器
	timer.cron.Start()

	return timer
}

// Add 添加定时任务，interval 单位：秒
func (s *sTimer) Add(tag string, interval time.Duration, f func(), exec bool) error {
	_, err := s.cron.NewJob(
		gocron.DurationJob(interval),
		gocron.NewTask(f),
		gocron.WithTags(tag),
	)
	if err != nil {
		logger.Error(fmt.Sprintf("%v", err))
		return err
	}
	if exec {
		f()
	}
	return nil
}

func GetCron() *sTimer {
	return corn
}
