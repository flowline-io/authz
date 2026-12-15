// Package flog 封装 zerolog + lumberjack.v2 日志（叶子基础包）。
package flog

import (
	"io"
	"os"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"gopkg.in/natefinch/lumberjack.v2"
)

// Options 日志配置。
type Options struct {
	Level      string
	File       string
	MaxSizeMB  int
	MaxBackups int
	MaxAgeDays int
	Console    bool
	JSON       bool
}

var logger = zerolog.New(os.Stdout).With().Timestamp().Logger()

// Init 初始化全局日志。
func Init(o Options) zerolog.Logger {
	var writers []io.Writer
	if o.Console || o.File == "" {
		if o.JSON {
			writers = append(writers, os.Stdout)
		} else {
			writers = append(writers, zerolog.ConsoleWriter{Out: os.Stdout, TimeFormat: time.RFC3339})
		}
	}
	if o.File != "" {
		size := o.MaxSizeMB
		if size <= 0 {
			size = 100
		}
		writers = append(writers, &lumberjack.Logger{
			Filename: o.File, MaxSize: size, MaxBackups: o.MaxBackups, MaxAge: o.MaxAgeDays, Compress: true,
		})
	}
	lvl, err := zerolog.ParseLevel(strings.ToLower(o.Level))
	if err != nil || o.Level == "" {
		lvl = zerolog.InfoLevel
	}
	logger = zerolog.New(zerolog.MultiLevelWriter(writers...)).Level(lvl).With().Timestamp().Logger()
	return logger
}

// L 返回全局 logger。
func L() *zerolog.Logger { return &logger }

// SetOutput 用于测试替换输出。
func SetOutput(w io.Writer) { logger = logger.Output(w) }
