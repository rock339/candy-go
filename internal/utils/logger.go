// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Level is a log severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
	LevelFatal
)

var (
	logMu        sync.Mutex
	logOut       io.Writer = os.Stderr
	logLevel               = LevelInfo
	logTimestamp           = true
	logCloser    io.Closer
)

// SetLogLevel sets the minimum severity that will be emitted.
func SetLogLevel(level Level) {
	logMu.Lock()
	defer logMu.Unlock()
	logLevel = level
}

// SetLogTimestamp controls whether each line is prefixed with a timestamp.
func SetLogTimestamp(enabled bool) {
	logMu.Lock()
	defer logMu.Unlock()
	logTimestamp = enabled
}

// SetupLogFile redirects logs to <dir>/app.log with size based rotation.
func SetupLogFile(dir string) error {
	writer, err := newRotatingWriter(dir)
	if err != nil {
		return err
	}
	logMu.Lock()
	defer logMu.Unlock()
	logOut = writer
	logCloser = writer
	return nil
}

// CloseLog releases the log file, if any.
func CloseLog() {
	logMu.Lock()
	defer logMu.Unlock()
	if logCloser != nil {
		_ = logCloser.Close()
		logCloser = nil
	}
	logOut = os.Stderr
}

func levelName(level Level) string {
	switch level {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warning"
	case LevelError:
		return "error"
	case LevelFatal:
		return "fatal"
	default:
		return "unknown"
	}
}

func logf(level Level, format string, args ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	if level < logLevel {
		return
	}
	line := ""
	if logTimestamp {
		line = time.Now().Format("2006-01-02 15:04:05") + " "
	}
	line += fmt.Sprintf("[%s] %s\n", levelName(level), fmt.Sprintf(format, args...))
	_, _ = io.WriteString(logOut, line)
}

// Debugf logs at debug level.
func Debugf(format string, args ...any) { logf(LevelDebug, format, args...) }

// Infof logs at info level.
func Infof(format string, args ...any) { logf(LevelInfo, format, args...) }

// Warnf logs at warning level.
func Warnf(format string, args ...any) { logf(LevelWarn, format, args...) }

// Errorf logs at error level.
func Errorf(format string, args ...any) { logf(LevelError, format, args...) }

// Fatalf logs at fatal level and exits the process.
func Fatalf(format string, args ...any) {
	logf(LevelFatal, format, args...)
	os.Exit(1)
}
