package log

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/samber/lo"
)

const (
	FormatText = "text"
	FormatJSON = "json"

	LevelDebug = slog.LevelDebug
	LevelInfo  = slog.LevelInfo
	LevelWarn  = slog.LevelWarn
	LevelError = slog.LevelError
	LevelFatal = slog.Level(12)

	PrefixContainerImage   = "image"
	PrefixPackage          = "pkg"
	PrefixVulnerability    = "vuln"
	PrefixMisconfiguration = "misconfig"
	PrefixSecret           = "secret"
	PrefixLicense          = "license"
	PrefixVulnerabilityDB  = "vulndb"
	PrefixJavaDB           = "javadb"
	PrefixSPDX             = "spdx"
	PrefixCycloneDX        = "cyclonedx"
)

// Logger is an alias of slog.Logger
type Logger = slog.Logger

// New creates a new Logger with the given non-nil Handler.
func New(h slog.Handler) *Logger {
	return slog.New(h)
}

// InitLogger initializes the logger variable and flushes the buffered logs if needed.
func InitLogger(debug, disable bool) {
	InitLoggerWithFormat(debug, disable, FormatText)
}

// InitLoggerWithFormat initializes the default logger with the selected output format.
func InitLoggerWithFormat(debug, disable bool, format string) {
	level := lo.Ternary(debug, slog.LevelDebug, slog.LevelInfo)
	out := lo.Ternary(disable, io.Discard, io.Writer(os.Stderr))
	var h slog.Handler
	if format == FormatJSON {
		h = newJSONHandler(out, level)
	} else {
		h = NewHandler(out, &Options{Level: level})
	}

	// Flush the buffered logs if needed.
	if d, ok := slog.Default().Handler().(*DeferredHandler); ok {
		d.Flush(h)
	}

	slog.SetDefault(New(h))
}

// jsonHandler adds Trivy's contextual fields to the standard JSON handler.
type jsonHandler struct {
	slog.Handler
	prefix logPrefix
}

func newJSONHandler(out io.Writer, level slog.Level) *jsonHandler {
	return &jsonHandler{Handler: slog.NewJSONHandler(out, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if isLogPrefix(attr) {
				return slog.Attr{}
			}
			if len(groups) == 0 && attr.Key == slog.LevelKey && attr.Value.Any() == LevelFatal {
				return slog.String(slog.LevelKey, "FATAL")
			}
			return attr
		},
	})}
}

func (h *jsonHandler) Handle(ctx context.Context, r slog.Record) error {
	prefix := cmp.Or(string(findKey[logPrefix](prefixKey, r)), contextualPrefix(ctx), string(h.prefix))
	r = r.Clone()
	r.AddAttrs(contextualAttrs(ctx)...)
	if prefix != "" {
		r.AddAttrs(slog.String(prefixKey, strings.TrimSuffix(strings.TrimPrefix(prefix, "["), "] ")))
	}
	return h.Handler.Handle(ctx, r)
}

func (h *jsonHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	derived := *h
	for _, attr := range attrs {
		if prefix, ok := attr.Value.Any().(logPrefix); ok {
			derived.prefix = prefix
		}
	}
	derived.Handler = h.Handler.WithAttrs(attrs)
	return &derived
}

func (h *jsonHandler) WithGroup(name string) slog.Handler {
	return &jsonHandler{Handler: h.Handler.WithGroup(name), prefix: h.prefix}
}

var (
	// With calls [Logger.With] on the default logger.
	With = slog.With

	SetDefault = slog.SetDefault

	Debug        = slog.Debug
	DebugContext = slog.DebugContext
	Info         = slog.Info
	InfoContext  = slog.InfoContext
	Warn         = slog.Warn
	WarnContext  = slog.WarnContext
	Error        = slog.Error
	ErrorContext = slog.ErrorContext
)

// WithPrefix calls [Logger.With] with the prefix on the default logger.
//
// Note: If WithPrefix is called within init() or during global variable
// initialization, it will use the default logger of log/slog package
// before Trivy's logger is set up. In such cases, it's recommended to pass the prefix
// via WithContextPrefix to ensure the correct logger is used.
func WithPrefix(prefix string) *Logger {
	return slog.Default().With(Prefix(prefix))
}

func Debugf(format string, args ...any) { slog.Default().Debug(fmt.Sprintf(format, args...)) }
func Infof(format string, args ...any)  { slog.Default().Info(fmt.Sprintf(format, args...)) }
func Warnf(format string, args ...any)  { slog.Default().Warn(fmt.Sprintf(format, args...)) }
func Errorf(format string, args ...any) { slog.Default().Error(fmt.Sprintf(format, args...)) }

// Fatal for logging fatal errors
func Fatal(msg string, args ...any) {
	// Fatal errors should be logged to stderr even if the logger is disabled.
	switch h := slog.Default().Handler().(type) {
	case *ColorHandler:
		h.out = os.Stderr
	case *jsonHandler:
		slog.SetDefault(New(newJSONHandler(os.Stderr, slog.LevelInfo)))
	default:
		slog.SetDefault(New(NewHandler(os.Stderr, &Options{})))
	}
	slog.Default().Log(context.Background(), LevelFatal, msg, args...)
	os.Exit(1)
}
