package log

// noopLogger is a logger that does nothing.
type noopLogger struct{}

// Noop returns a logger that does nothing.
func Noop() Logger {
	return &noopLogger{}
}

func (n *noopLogger) Debug(_ string, _ ...Field) {}
func (n *noopLogger) Info(_ string, _ ...Field)  {}
func (n *noopLogger) Warn(_ string, _ ...Field)  {}
func (n *noopLogger) Error(_ string, _ ...Field) {}

func (n *noopLogger) With(_ ...Field) Logger {
	return n
}
