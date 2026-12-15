// Package flog wraps zerolog + lumberjack.v2 logging (leaf foundation package).
package flog

import (
	"io"
	"os"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"gopkg.in/natefinch/lumberjack.v2"
)

// Options holds logging settings.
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

// Init initializes the global logger.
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

// L returns the global logger.
func L() *zerolog.Logger { return &logger }

// SetOutput replaces output in tests.
func SetOutput(w io.Writer) { logger = logger.Output(w) }
