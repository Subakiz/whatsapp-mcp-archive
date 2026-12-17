package main

import waLog "go.mau.fi/whatsmeow/util/log"

type redactedWALogger struct {
	logger *RedactedLogger
	module string
}

func (l redactedWALogger) Warnf(string, ...any) {
	l.logger.Warnf(l.module, "whatsmeow_warning", nil)
}

func (l redactedWALogger) Errorf(string, ...any) {
	l.logger.Errorf(l.module, "whatsmeow_error", nil)
}

func (l redactedWALogger) Infof(string, ...any)  {}
func (l redactedWALogger) Debugf(string, ...any) {}

// Sub discards library-supplied module names, which can contain dynamic values.
func (l redactedWALogger) Sub(string) waLog.Logger { return l }
