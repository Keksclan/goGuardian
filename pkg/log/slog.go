package log

import (
	"context"
	"log/slog"
)

// slogLogger wraps slog.Logger.
type slogLogger struct {
	l      *slog.Logger
	fields []Field
}

// NewSlog creates a Logger backed by slog.
func NewSlog(l *slog.Logger) Logger {
	if l == nil {
		l = slog.Default()
	}
	return &slogLogger{l: l}
}

func (s *slogLogger) toAttrs(fields []Field) []slog.Attr {
	attrs := make([]slog.Attr, 0, len(s.fields)+len(fields))
	for _, f := range s.fields {
		attrs = append(attrs, slog.Any(f.Key, f.Value))
	}
	for _, f := range fields {
		attrs = append(attrs, slog.Any(f.Key, f.Value))
	}
	return attrs
}

func (s *slogLogger) Debug(msg string, fields ...Field) {
	s.l.LogAttrs(context.Background(), slog.LevelDebug, msg, s.toAttrs(fields)...)
}

func (s *slogLogger) Info(msg string, fields ...Field) {
	s.l.LogAttrs(context.Background(), slog.LevelInfo, msg, s.toAttrs(fields)...)
}

func (s *slogLogger) Warn(msg string, fields ...Field) {
	s.l.LogAttrs(context.Background(), slog.LevelWarn, msg, s.toAttrs(fields)...)
}

func (s *slogLogger) Error(msg string, fields ...Field) {
	s.l.LogAttrs(context.Background(), slog.LevelError, msg, s.toAttrs(fields)...)
}

func (s *slogLogger) With(fields ...Field) Logger {
	newFields := make([]Field, 0, len(s.fields)+len(fields))
	newFields = append(newFields, s.fields...)
	newFields = append(newFields, fields...)
	return &slogLogger{l: s.l, fields: newFields}
}
