package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/appnet-org/proxy-grpc/element"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/sys/unix"
)

const (
	// DefaultBufferSize is the size of the buffer used for reading data
	DefaultBufferSize = 4096
)

// LoggingConfig holds logging configuration
type LoggingConfig struct {
	Level  string
	Format string
}

var logger *zap.Logger

// InitLogging initializes the logger
func InitLogging(config *LoggingConfig) error {
	var zapConfig zap.Config
	if config.Format == "json" {
		zapConfig = zap.NewProductionConfig()
	} else {
		zapConfig = zap.NewDevelopmentConfig()
	}

	// Set log level
	switch config.Level {
	case "debug":
		zapConfig.Level = zap.NewAtomicLevelAt(zapcore.DebugLevel)
	case "info":
		zapConfig.Level = zap.NewAtomicLevelAt(zapcore.InfoLevel)
	case "warn":
		zapConfig.Level = zap.NewAtomicLevelAt(zapcore.WarnLevel)
	case "error":
		zapConfig.Level = zap.NewAtomicLevelAt(zapcore.ErrorLevel)
	default:
		zapConfig.Level = zap.NewAtomicLevelAt(zapcore.DebugLevel)
	}

	var err error
	logger, err = zapConfig.Build(zap.AddCallerSkip(1))
	if err != nil {
		return err
	}
	return nil
}

// Debug logs a debug message
func Debug(msg string, fields ...zap.Field) {
	if logger != nil {
		logger.Debug(msg, fields...)
	}
}

// Info logs an info message
func Info(msg string, fields ...zap.Field) {
	if logger != nil {
		logger.Info(msg, fields...)
	}
}

// Warn logs a warning message
func Warn(msg string, fields ...zap.Field) {
	if logger != nil {
		logger.Warn(msg, fields...)
	}
}

// Error logs an error message
func Error(msg string, fields ...zap.Field) {
	if logger != nil {
		logger.Error(msg, fields...)
	}
}

// Fatal logs a fatal message and exits
func Fatal(msg string, fields ...zap.Field) {
	if logger != nil {
		logger.Fatal(msg, fields...)
	} else {
		panic(fmt.Sprintf("%s: %v", msg, fields))
	}
}

// GRPCFrame represents a gRPC frame
type GRPCFrame struct {
	Compressed  bool
	Length      uint32
	Data        []byte
	PacketCount int    // Number of TCP packets needed to receive this frame
	StreamID    uint32 // HTTP/2 stream ID (0 for raw gRPC frames)
}

// GRPCFrameReader reads gRPC frames from a connection
type GRPCFrameReader struct {
	conn                  net.Conn
	buf                   []byte
	isHTTP2               bool
	http2PrefaceSkipped   bool
	http2PrefaceForwarded bool // Track if we've forwarded the preface
}

// NewGRPCFrameReader creates a new GRPC frame reader
func NewGRPCFrameReader(conn net.Conn) *GRPCFrameReader {
	return &GRPCFrameReader{
		conn: conn,
		buf:  make([]byte, 0, DefaultBufferSize),
	}
}

// IsHTTP2 returns true if the connection is using HTTP/2 framing
func (r *GRPCFrameReader) IsHTTP2() bool {
	return r.isHTTP2
}

// ReadFrame reads a complete gRPC frame
// Returns the frame and the number of TCP reads (packets) needed to receive it
// Handles both raw gRPC frames and gRPC over HTTP/2
// If forwardConn is provided and HTTP/2 is detected, control frames will be forwarded
func (r *GRPCFrameReader) ReadFrame(forwardConn net.Conn) (*GRPCFrame, error) {
	// If we haven't determined the protocol yet, peek at the first bytes
	if !r.isHTTP2 && !r.http2PrefaceSkipped {
		// Peek at first 5 bytes to detect HTTP/2 connection preface
		peekBuf := make([]byte, 5)
		n, err := r.conn.Read(peekBuf)
		if err != nil {
			if err == io.EOF {
				return nil, io.EOF
			}
			return nil, err
		}
		if n < 5 {
			// Not enough data, put it back in buffer and try raw gRPC
			r.buf = append(r.buf, peekBuf[:n]...)
		} else {
			// Check if this is HTTP/2 connection preface: "PRI *" = 0x505249202a
			if peekBuf[0] == 0x50 && peekBuf[1] == 0x52 && peekBuf[2] == 0x49 && peekBuf[3] == 0x20 && peekBuf[4] == 0x2a {
				r.isHTTP2 = true
				Info("Detected HTTP/2 connection preface, switching to HTTP/2 frame parsing",
					zap.String("conn", r.conn.RemoteAddr().String()))
				// Read the full HTTP/2 connection preface (24 bytes total)
				// We already read 5 bytes, need 19 more
				prefaceRemaining := make([]byte, 19)
				offset := 0
				for offset < 19 {
					read, err := r.conn.Read(prefaceRemaining[offset:])
					if err != nil {
						return nil, fmt.Errorf("failed to read HTTP/2 connection preface: %w", err)
					}
					offset += read
				}
				// Store the full preface for forwarding
				fullPreface := make([]byte, 24)
				copy(fullPreface[0:5], peekBuf)
				copy(fullPreface[5:24], prefaceRemaining)
				r.buf = append(r.buf, fullPreface...)
				r.http2PrefaceSkipped = true
				Debug("Read HTTP/2 connection preface (will be forwarded with first frame)",
					zap.String("conn", r.conn.RemoteAddr().String()))
			} else {
				// Not HTTP/2, treat as raw gRPC frame
				r.buf = append(r.buf, peekBuf...)
			}
		}
	}

	// If we have buffered data and it's not HTTP/2, use it for raw gRPC
	// If it's HTTP/2, the buffer contains the preface which will be forwarded with the first frame
	if len(r.buf) > 0 && !r.isHTTP2 {
		// Handle raw gRPC frame from buffer
		return r.readRawGRPCFrame(forwardConn)
	}

	if r.isHTTP2 {
		// For HTTP/2, forward control frames if forwardConn is provided
		return r.readHTTP2Frame(forwardConn)
	}

	return r.readRawGRPCFrame(forwardConn)
}

// getHTTP2FrameTypeName returns a human-readable name for HTTP/2 frame types
func getHTTP2FrameTypeName(frameType uint8) string {
	names := map[uint8]string{
		0: "DATA",
		1: "HEADERS",
		2: "PRIORITY",
		3: "RST_STREAM",
		4: "SETTINGS",
		5: "PUSH_PROMISE",
		6: "PING",
		7: "GOAWAY",
		8: "WINDOW_UPDATE",
		9: "CONTINUATION",
	}
	if name, ok := names[frameType]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN(%d)", frameType)
}

// extractGRPCFromHTTP2DataFrame extracts gRPC message from an HTTP/2 DATA frame
func (r *GRPCFrameReader) extractGRPCFromHTTP2DataFrame(h2Header []byte, payload []byte, forwardConn net.Conn) (*GRPCFrame, error) {
	// Parse HTTP/2 frame header
	frameType := h2Header[3]
	flags := h2Header[4]
	streamID := uint32(h2Header[5])<<24 | uint32(h2Header[6])<<16 | uint32(h2Header[7])<<8 | uint32(h2Header[8])
	streamID &= 0x7FFFFFFF

	if frameType != 0 {
		return nil, fmt.Errorf("expected DATA frame (type 0), got type %d", frameType)
	}

	// DATA frame contains gRPC message
	// gRPC payload format: 1 byte compression flag + 4 bytes length + data
	if len(payload) < 5 {
		return nil, fmt.Errorf("HTTP/2 DATA frame too small for gRPC payload: %d bytes", len(payload))
	}

	compressed := (payload[0] & 0x01) != 0
	grpcLength := binary.BigEndian.Uint32(payload[1:5])

	if len(payload) < 5+int(grpcLength) {
		return nil, fmt.Errorf("HTTP/2 DATA frame incomplete: expected %d bytes, got %d", 5+int(grpcLength), len(payload))
	}

	grpcData := payload[5 : 5+grpcLength]

	Info("Extracted gRPC message from HTTP/2 DATA frame",
		zap.String("conn", r.conn.RemoteAddr().String()),
		zap.Uint32("streamID", streamID),
		zap.Bool("compressed", compressed),
		zap.Uint32("grpcLength", grpcLength),
		zap.Int("dataSize", len(grpcData)),
		zap.Uint8("flags", flags))

	return &GRPCFrame{
		Compressed:  compressed,
		Length:      grpcLength,
		Data:        grpcData,
		PacketCount: 1, // Approximate
		StreamID:    streamID,
	}, nil
}

// readHTTP2Frame reads an HTTP/2 frame and extracts gRPC data from DATA frames
// If forwardConn is provided, non-DATA frames will be forwarded immediately
func (r *GRPCFrameReader) readHTTP2Frame(forwardConn net.Conn) (*GRPCFrame, error) {
	packetCount := 0
	frameCount := 0

	Info("Starting HTTP/2 frame reading loop",
		zap.String("conn", r.conn.RemoteAddr().String()))

	for {
		frameCount++
		Debug("Reading HTTP/2 frame",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Int("frameCount", frameCount),
			zap.Int("packetCount", packetCount))

		// Read HTTP/2 frame header (9 bytes)
		// Format: Length (24 bits) + Type (8 bits) + Flags (8 bits) + Stream ID (31 bits)
		h2Header := make([]byte, 9)
		headerOffset := 0
		for headerOffset < 9 {
			Debug("Reading HTTP/2 frame header bytes",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("headerOffset", headerOffset),
				zap.Int("remaining", 9-headerOffset),
				zap.Int("packetCount", packetCount+1))

			n, err := r.conn.Read(h2Header[headerOffset:])
			packetCount++
			if err != nil {
				// Check if this is a connection reset or closed connection
				if err == io.EOF {
					Debug("EOF while reading HTTP/2 frame header",
						zap.String("conn", r.conn.RemoteAddr().String()),
						zap.Int("headerOffset", headerOffset),
						zap.Int("packetCount", packetCount),
						zap.Int("frameCount", frameCount))
					return nil, io.EOF
				}
				// Log connection errors but don't treat them as fatal - the connection might have been closed
				errStr := err.Error()
				if strings.Contains(errStr, "connection reset") || strings.Contains(errStr, "broken pipe") {
					Info("Connection closed/reset while reading HTTP/2 frame",
						zap.String("conn", r.conn.RemoteAddr().String()),
						zap.Int("headerOffset", headerOffset),
						zap.Int("packetCount", packetCount),
						zap.Int("frameCount", frameCount),
						zap.Error(err))
					return nil, io.EOF
				}
				Error("Error reading HTTP/2 frame header",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.Int("headerOffset", headerOffset),
					zap.Int("bytesRead", n),
					zap.Int("packetCount", packetCount),
					zap.Int("frameCount", frameCount),
					zap.Error(err))
				return nil, err
			}
			if n == 0 {
				Debug("EOF while reading HTTP/2 frame header",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.Int("headerOffset", headerOffset),
					zap.Int("packetCount", packetCount),
					zap.Int("frameCount", frameCount))
				return nil, io.EOF
			}
			headerOffset += n

			Debug("Read HTTP/2 frame header bytes",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("bytesRead", n),
				zap.Int("headerOffset", headerOffset),
				zap.Int("packetCount", packetCount))
		}

		// Check if this is actually the HTTP/2 connection preface (shouldn't happen, but handle it)
		if h2Header[0] == 0x50 && h2Header[1] == 0x52 && h2Header[2] == 0x49 && h2Header[3] == 0x20 && h2Header[4] == 0x2a {
			Warn("Unexpected HTTP/2 connection preface encountered while reading frames, skipping",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("frameCount", frameCount))
			// Read and discard the remaining 15 bytes of the preface
			prefaceRemaining := make([]byte, 15)
			offset := 0
			for offset < 15 {
				n, err := r.conn.Read(prefaceRemaining[offset:])
				if err != nil {
					return nil, fmt.Errorf("failed to read remaining HTTP/2 connection preface: %w", err)
				}
				offset += n
			}
			// Continue to read the next frame
			continue
		}

		// Parse HTTP/2 frame header
		length := uint32(h2Header[0])<<16 | uint32(h2Header[1])<<8 | uint32(h2Header[2])
		frameType := h2Header[3]
		flags := h2Header[4]
		streamID := uint32(h2Header[5])<<24 | uint32(h2Header[6])<<16 | uint32(h2Header[7])<<8 | uint32(h2Header[8])
		streamID &= 0x7FFFFFFF // Clear R bit

		// Validate frame length (HTTP/2 max frame size is 2^24-1 = 16,777,215 bytes)
		// But in practice, frames are typically much smaller (default max is 16384)
		// Reject frames larger than 16MB (absolute max) or suspiciously large frames (>1MB suggests misalignment)
		if length > 16777215 {
			Error("HTTP/2 frame length exceeds maximum (2^24-1)",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Uint32("length", length),
				zap.Uint8("frameType", frameType),
				zap.String("headerHex", fmt.Sprintf("%x", h2Header)))
			return nil, fmt.Errorf("HTTP/2 frame length %d exceeds maximum frame size (16777215)", length)
		}
		if length > 1024*1024 { // 1MB - suspiciously large, likely misalignment
			Warn("HTTP/2 frame length is suspiciously large, possible data misalignment",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Uint32("length", length),
				zap.Uint8("frameType", frameType),
				zap.String("headerHex", fmt.Sprintf("%x", h2Header)),
				zap.String("suggestion", "This might indicate the connection preface was not properly consumed"))
			// Still try to read it, but log a warning
		}

		frameTypeName := getHTTP2FrameTypeName(frameType)

		Info("Read HTTP/2 frame header",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.String("frameType", frameTypeName),
			zap.Uint8("type", frameType),
			zap.Uint8("flags", flags),
			zap.Uint32("streamID", streamID),
			zap.Uint32("length", length),
			zap.Int("frameCount", frameCount),
			zap.Int("packetCount", packetCount),
			zap.String("headerHex", fmt.Sprintf("%x", h2Header)))

		// Read frame payload
		var payload []byte
		if length > 0 {
			Debug("Reading HTTP/2 frame payload",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.String("frameType", frameTypeName),
				zap.Uint32("streamID", streamID),
				zap.Uint32("payloadLength", length))

			payload = make([]byte, length)
			payloadOffset := 0
			for payloadOffset < int(length) {
				remaining := int(length) - payloadOffset
				Debug("Reading HTTP/2 frame payload bytes",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.String("frameType", frameTypeName),
					zap.Uint32("streamID", streamID),
					zap.Int("payloadOffset", payloadOffset),
					zap.Int("remaining", remaining),
					zap.Uint32("totalLength", length),
					zap.Int("packetCount", packetCount+1))

				n, err := r.conn.Read(payload[payloadOffset:])
				packetCount++
				if err != nil {
					Error("Error reading HTTP/2 frame payload",
						zap.String("conn", r.conn.RemoteAddr().String()),
						zap.String("frameType", frameTypeName),
						zap.Uint32("streamID", streamID),
						zap.Int("payloadOffset", payloadOffset),
						zap.Uint32("expectedLength", length),
						zap.Int("bytesRead", payloadOffset),
						zap.Int("packetCount", packetCount),
						zap.Error(err))
					if err == io.EOF {
						return nil, io.ErrUnexpectedEOF
					}
					return nil, err
				}
				if n == 0 {
					Debug("EOF while reading HTTP/2 frame payload",
						zap.String("conn", r.conn.RemoteAddr().String()),
						zap.String("frameType", frameTypeName),
						zap.Uint32("streamID", streamID),
						zap.Int("payloadOffset", payloadOffset),
						zap.Uint32("expectedLength", length),
						zap.Int("packetCount", packetCount))
					return nil, io.EOF
				}
				payloadOffset += n

				Debug("Read HTTP/2 frame payload bytes",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.String("frameType", frameTypeName),
					zap.Uint32("streamID", streamID),
					zap.Int("bytesRead", n),
					zap.Int("payloadOffset", payloadOffset),
					zap.Uint32("expectedLength", length),
					zap.Int("remaining", int(length)-payloadOffset),
					zap.Int("packetCount", packetCount))
			}

			Info("Completed reading HTTP/2 frame payload",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.String("frameType", frameTypeName),
				zap.Uint32("streamID", streamID),
				zap.Uint32("payloadLength", length),
				zap.Int("totalBytesRead", len(payload)),
				zap.Int("packetCount", packetCount))
		} else {
			Debug("HTTP/2 frame has zero-length payload",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.String("frameType", frameTypeName),
				zap.Uint32("streamID", streamID),
				zap.Int("packetCount", packetCount))
		}

		// Type 0 = DATA frame (contains gRPC payload)
		if frameType == 0 {
			Info("Processing HTTP/2 DATA frame",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Uint32("streamID", streamID),
				zap.Uint32("payloadLength", length),
				zap.Int("payloadSize", len(payload)),
				zap.Uint8("flags", flags))

			// DATA frame contains gRPC message
			// gRPC payload format: 1 byte compression flag + 4 bytes length + data
			if len(payload) < 5 {
				Error("HTTP/2 DATA frame too small for gRPC payload",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.Uint32("streamID", streamID),
					zap.Int("payloadSize", len(payload)),
					zap.Int("minimumRequired", 5))
				return nil, fmt.Errorf("HTTP/2 DATA frame too small for gRPC payload: %d bytes", len(payload))
			}

			compressed := (payload[0] & 0x01) != 0
			grpcLength := binary.BigEndian.Uint32(payload[1:5])

			Debug("Parsed gRPC header from HTTP/2 DATA frame",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Uint32("streamID", streamID),
				zap.Bool("compressed", compressed),
				zap.Uint32("grpcLength", grpcLength),
				zap.Int("payloadSize", len(payload)),
				zap.String("firstBytesHex", fmt.Sprintf("%x", payload[:min(10, len(payload))])))

			if len(payload) < 5+int(grpcLength) {
				Error("HTTP/2 DATA frame incomplete for gRPC payload",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.Uint32("streamID", streamID),
					zap.Uint32("grpcLength", grpcLength),
					zap.Int("payloadSize", len(payload)),
					zap.Int("expectedSize", 5+int(grpcLength)),
					zap.Int("missingBytes", 5+int(grpcLength)-len(payload)))
				return nil, fmt.Errorf("HTTP/2 DATA frame incomplete: expected %d bytes, got %d", 5+int(grpcLength), len(payload))
			}

			grpcData := payload[5 : 5+grpcLength]

			Info("Successfully extracted gRPC message from HTTP/2 DATA frame",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Uint32("streamID", streamID),
				zap.Bool("compressed", compressed),
				zap.Uint32("grpcLength", grpcLength),
				zap.Int("dataSize", len(grpcData)),
				zap.Int("packetCount", packetCount),
				zap.Int("frameCount", frameCount))

			return &GRPCFrame{
				Compressed:  compressed,
				Length:      grpcLength,
				Data:        grpcData,
				PacketCount: packetCount,
			}, nil
		}

		// Forward non-DATA frames (SETTINGS, WINDOW_UPDATE, etc.) if forwardConn is provided
		if forwardConn != nil {
			// Write HTTP/2 connection preface before the first frame if not already written
			if !r.http2PrefaceForwarded {
				// Check if we have a stored preface in the buffer (from detection)
				if len(r.buf) >= 24 {
					// Use the stored preface
					preface := r.buf[:24]
					if _, err := forwardConn.Write(preface); err != nil {
						Error("Failed to write HTTP/2 connection preface when forwarding",
							zap.String("conn", r.conn.RemoteAddr().String()),
							zap.Error(err))
						return nil, fmt.Errorf("failed to write HTTP/2 connection preface: %w", err)
					}
					r.buf = r.buf[24:]
					Debug("Forwarded stored HTTP/2 connection preface",
						zap.String("conn", r.conn.RemoteAddr().String()))
				} else {
					// Generate a new preface (for server-initiated HTTP/2)
					preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
					if _, err := forwardConn.Write(preface); err != nil {
						Error("Failed to write HTTP/2 connection preface when forwarding",
							zap.String("conn", r.conn.RemoteAddr().String()),
							zap.Error(err))
						return nil, fmt.Errorf("failed to write HTTP/2 connection preface: %w", err)
					}
					Debug("Wrote new HTTP/2 connection preface before forwarding first frame",
						zap.String("conn", r.conn.RemoteAddr().String()))
				}
				r.http2PrefaceForwarded = true
			}

			// Reconstruct the full HTTP/2 frame (header + payload)
			fullFrame := make([]byte, 9+len(payload))
			copy(fullFrame[0:9], h2Header)
			if len(payload) > 0 {
				copy(fullFrame[9:], payload)
			}

			Info("Forwarding HTTP/2 control frame",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.String("frameType", frameTypeName),
				zap.Uint8("type", frameType),
				zap.Uint32("streamID", streamID),
				zap.Uint32("length", length),
				zap.Int("frameSize", len(fullFrame)))

			if _, err := forwardConn.Write(fullFrame); err != nil {
				Error("Failed to forward HTTP/2 control frame",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.String("frameType", frameTypeName),
					zap.Error(err))
				return nil, fmt.Errorf("failed to forward HTTP/2 frame: %w", err)
			}

			Debug("Successfully forwarded HTTP/2 control frame",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.String("frameType", frameTypeName),
				zap.Uint32("streamID", streamID))
		} else {
			Info("Skipping HTTP/2 frame (not DATA, no forward connection)",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.String("frameType", frameTypeName),
				zap.Uint8("type", frameType),
				zap.Uint32("streamID", streamID),
				zap.Uint32("length", length),
				zap.Int("payloadSize", len(payload)),
				zap.Int("frameCount", frameCount),
				zap.Int("packetCount", packetCount),
				zap.String("payloadPreview", fmt.Sprintf("%x", payload[:min(32, len(payload))])))
		}

		Debug("Continuing HTTP/2 frame reading loop",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Int("frameCount", frameCount),
			zap.Int("packetCount", packetCount))
	}
}

// min returns the minimum of two integers
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// readRawGRPCFrame reads a raw gRPC frame (5-byte header format)
// If forwardConn is provided and HTTP/2 is detected, it will switch to HTTP/2 mode
func (r *GRPCFrameReader) readRawGRPCFrame(forwardConn net.Conn) (*GRPCFrame, error) {
	packetCount := 0

	Debug("Reading raw gRPC frame",
		zap.String("conn", r.conn.RemoteAddr().String()))

	// Read frame header (5 bytes: 1 byte compression flag + 4 bytes length)
	header := make([]byte, 5)
	headerOffset := 0

	// Use buffered data if available
	if len(r.buf) > 0 {
		copyLen := len(r.buf)
		if copyLen > 5 {
			copyLen = 5
		}
		copy(header[:copyLen], r.buf[:copyLen])
		headerOffset = copyLen
		r.buf = r.buf[copyLen:]
	}

	for headerOffset < 5 {
		Debug("Reading frame header bytes",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Int("headerOffset", headerOffset),
			zap.Int("remaining", 5-headerOffset),
			zap.Int("packetCount", packetCount+1))

		n, err := r.conn.Read(header[headerOffset:])
		packetCount++
		if err != nil {
			Error("Error reading frame header",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("headerOffset", headerOffset),
				zap.Int("bytesRead", n),
				zap.Int("packetCount", packetCount),
				zap.Error(err))
			return nil, err
		}
		if n == 0 {
			Debug("EOF while reading frame header",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("headerOffset", headerOffset),
				zap.Int("packetCount", packetCount))
			return nil, io.EOF
		}
		headerOffset += n

		Debug("Read frame header bytes",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Int("bytesRead", n),
			zap.Int("headerOffset", headerOffset),
			zap.Int("packetCount", packetCount))
	}

	// First check if this is the HTTP/2 connection preface (shouldn't happen here, but handle it)
	if header[0] == 0x50 && header[1] == 0x52 && header[2] == 0x49 && header[3] == 0x20 && header[4] == 0x2a {
		Warn("HTTP/2 connection preface detected in readRawGRPCFrame, this should have been handled earlier",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.String("headerHex", fmt.Sprintf("%x", header)))
		// Read remaining bytes and store in buffer for forwarding
		prefaceRemaining := make([]byte, 19)
		offset := 0
		for offset < 19 {
			n, err := r.conn.Read(prefaceRemaining[offset:])
			if err != nil {
				return nil, fmt.Errorf("failed to read remaining HTTP/2 connection preface: %w", err)
			}
			offset += n
		}
		fullPreface := make([]byte, 24)
		copy(fullPreface[0:5], header)
		copy(fullPreface[5:24], prefaceRemaining)
		r.buf = append(r.buf, fullPreface...)
		r.isHTTP2 = true
		r.http2PrefaceSkipped = true
		// Continue to read HTTP/2 frames
		return r.readHTTP2Frame(forwardConn)
	}

	// Check if this might be HTTP/2 instead of raw gRPC
	// HTTP/2 frame: 3 bytes length (24-bit) + 1 byte type + 1 byte flags + 4 bytes stream ID
	// Raw gRPC frame: 1 byte flags + 4 bytes length (32-bit)
	// If we interpret the 5 bytes as HTTP/2: bytes 0-2 = length, byte 3 = type, byte 4 = flags
	http2Length24 := uint32(header[0])<<16 | uint32(header[1])<<8 | uint32(header[2])
	http2Type := header[3]
	http2Flags := header[4]

	// Check if this looks like HTTP/2:
	// 1. Length is reasonable for HTTP/2 (typically < 16384, but can be up to 2^24-1)
	// 2. Type is valid HTTP/2 frame type (0-9)
	// 3. First byte is 0x00 (common for both, but HTTP/2 length often starts with 0x00)
	if http2Length24 <= 16777215 && http2Type <= 9 && header[0] == 0x00 {
		// Read 4 more bytes to complete HTTP/2 frame header (stream ID)
		streamIDBytes := make([]byte, 4)
		streamIDOffset := 0
		for streamIDOffset < 4 {
			n, err := r.conn.Read(streamIDBytes[streamIDOffset:])
			if err != nil {
				// If we can't read, treat as raw gRPC
				break
			}
			streamIDOffset += n
		}

		if streamIDOffset == 4 {
			// We have a complete HTTP/2 frame header
			http2StreamID := uint32(streamIDBytes[0])<<24 | uint32(streamIDBytes[1])<<16 | uint32(streamIDBytes[2])<<8 | uint32(streamIDBytes[3])
			http2StreamID &= 0x7FFFFFFF // Clear R bit

			Info("Detected HTTP/2 frame (not raw gRPC), switching to HTTP/2 mode",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Uint32("http2Length", http2Length24),
				zap.Uint8("http2Type", http2Type),
				zap.String("http2TypeName", getHTTP2FrameTypeName(http2Type)),
				zap.Uint8("http2Flags", http2Flags),
				zap.Uint32("http2StreamID", http2StreamID))

			// Switch to HTTP/2 mode
			r.isHTTP2 = true
			r.http2PrefaceSkipped = true // No preface on server side

			// Reconstruct the complete HTTP/2 frame header
			h2Header := make([]byte, 9)
			copy(h2Header[0:5], header[0:5])
			copy(h2Header[5:9], streamIDBytes)

			// Read the frame payload
			var payload []byte
			if http2Length24 > 0 {
				payload = make([]byte, http2Length24)
				payloadOffset := 0
				for payloadOffset < int(http2Length24) {
					n, err := r.conn.Read(payload[payloadOffset:])
					if err != nil {
						return nil, fmt.Errorf("failed to read HTTP/2 frame payload: %w", err)
					}
					payloadOffset += n
				}
			}

			// Process the HTTP/2 frame
			if http2Type == 0 {
				// DATA frame - extract gRPC payload
				return r.extractGRPCFromHTTP2DataFrame(h2Header, payload, forwardConn)
			} else {
				// Control frame - forward it
				if forwardConn != nil {
					fullFrame := make([]byte, 9+len(payload))
					copy(fullFrame[0:9], h2Header)
					if len(payload) > 0 {
						copy(fullFrame[9:], payload)
					}
					if _, err := forwardConn.Write(fullFrame); err != nil {
						return nil, fmt.Errorf("failed to forward HTTP/2 frame: %w", err)
					}
					Info("Forwarded HTTP/2 control frame",
						zap.String("conn", r.conn.RemoteAddr().String()),
						zap.String("frameType", getHTTP2FrameTypeName(http2Type)),
						zap.Uint32("streamID", http2StreamID))
				}
				// Continue reading next frame
				return r.readHTTP2Frame(forwardConn)
			}
		}
	}

	// Treat as raw gRPC frame
	compressed := (header[0] & 0x01) != 0
	length := binary.BigEndian.Uint32(header[1:5])

	Info("Read raw gRPC frame header",
		zap.String("conn", r.conn.RemoteAddr().String()),
		zap.Bool("compressed", compressed),
		zap.Uint32("payloadLength", length),
		zap.Int("headerBytes", 5),
		zap.Int("packetCount", packetCount),
		zap.String("headerHex", fmt.Sprintf("%x", header)))

	// Validate length (sanity check)
	if length > 100*1024*1024 { // 100MB
		return nil, fmt.Errorf("suspiciously large frame length (%d bytes), possible HTTP/2 misdetection. Header: %x", length, header)
	}

	// Read frame payload
	data := make([]byte, length)
	if length > 0 {
		Debug("Starting to read frame payload",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Uint32("payloadLength", length))

		dataOffset := 0
		for dataOffset < int(length) {
			remaining := int(length) - dataOffset
			Debug("Reading frame payload bytes",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("dataOffset", dataOffset),
				zap.Int("remaining", remaining),
				zap.Uint32("totalLength", length),
				zap.Int("packetCount", packetCount+1))

			n, err := r.conn.Read(data[dataOffset:])
			packetCount++
			if err != nil {
				if err == io.EOF && dataOffset < int(length) {
					Warn("Unexpected EOF while reading frame payload",
						zap.String("conn", r.conn.RemoteAddr().String()),
						zap.Int("dataOffset", dataOffset),
						zap.Uint32("expectedLength", length),
						zap.Int("bytesRead", dataOffset),
						zap.Int("packetCount", packetCount),
						zap.Error(err))
					return nil, io.ErrUnexpectedEOF
				}
				Error("Error reading frame payload",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.Int("dataOffset", dataOffset),
					zap.Uint32("expectedLength", length),
					zap.Int("bytesRead", dataOffset),
					zap.Int("packetCount", packetCount),
					zap.Error(err))
				return nil, err
			}
			if n == 0 {
				Debug("EOF while reading frame payload",
					zap.String("conn", r.conn.RemoteAddr().String()),
					zap.Int("dataOffset", dataOffset),
					zap.Uint32("expectedLength", length),
					zap.Int("packetCount", packetCount))
				return nil, io.EOF
			}
			dataOffset += n

			Debug("Read frame payload bytes",
				zap.String("conn", r.conn.RemoteAddr().String()),
				zap.Int("bytesRead", n),
				zap.Int("dataOffset", dataOffset),
				zap.Uint32("expectedLength", length),
				zap.Int("remaining", int(length)-dataOffset),
				zap.Int("packetCount", packetCount))
		}

		Info("Completed reading frame payload",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Uint32("payloadLength", length),
			zap.Int("totalBytesRead", len(data)),
			zap.Int("packetCount", packetCount))
	} else {
		Debug("Frame has zero-length payload, skipping payload read",
			zap.String("conn", r.conn.RemoteAddr().String()),
			zap.Int("packetCount", packetCount))
	}

	frame := &GRPCFrame{
		Compressed:  compressed,
		Length:      length,
		Data:        data,
		PacketCount: packetCount,
		StreamID:    0, // Raw gRPC frames don't have stream IDs
	}

	Info("Successfully read complete raw gRPC frame",
		zap.String("conn", r.conn.RemoteAddr().String()),
		zap.Bool("compressed", frame.Compressed),
		zap.Uint32("length", frame.Length),
		zap.Int("dataSize", len(frame.Data)),
		zap.Int("packetCount", frame.PacketCount))

	return frame, nil
}

// WriteFrame writes a gRPC frame to a connection
// If isHTTP2 is true, writes HTTP/2 DATA frames instead of raw gRPC frames
func WriteFrame(conn net.Conn, frame *GRPCFrame, isHTTP2 bool, http2PrefaceWritten *bool) error {
	if isHTTP2 {
		return writeHTTP2Frame(conn, frame, http2PrefaceWritten)
	}
	return writeRawGRPCFrame(conn, frame)
}

// writeHTTP2Frame writes a gRPC frame as an HTTP/2 DATA frame
func writeHTTP2Frame(conn net.Conn, frame *GRPCFrame, http2PrefaceWritten *bool) error {
	// Write HTTP/2 connection preface on first write if needed
	// The preface is: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (24 bytes)
	if !*http2PrefaceWritten {
		preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		if _, err := conn.Write(preface); err != nil {
			errStr := err.Error()
			if strings.Contains(errStr, "broken pipe") || strings.Contains(errStr, "connection reset") {
				return io.EOF
			}
			return fmt.Errorf("failed to write HTTP/2 connection preface: %w", err)
		}
		*http2PrefaceWritten = true
		Debug("Wrote HTTP/2 connection preface",
			zap.String("conn", conn.RemoteAddr().String()))
	}

	// Build gRPC payload: 1 byte compression flag + 4 bytes length + data
	grpcPayloadLen := 5 + len(frame.Data)
	grpcPayload := make([]byte, grpcPayloadLen)
	if frame.Compressed {
		grpcPayload[0] = 0x01
	} else {
		grpcPayload[0] = 0x00
	}
	binary.BigEndian.PutUint32(grpcPayload[1:5], uint32(len(frame.Data)))
	copy(grpcPayload[5:], frame.Data)

	// HTTP/2 DATA frame format:
	// - Length (24 bits, 3 bytes): length of payload
	// - Type (8 bits, 1 byte): 0 = DATA
	// - Flags (8 bits, 1 byte): END_STREAM (0x01) if this is the last frame
	// - Stream ID (31 bits, 4 bytes): stream identifier (R bit cleared)
	// - Payload: the actual data

	// Use the stream ID from the frame (0 for raw gRPC, actual ID for HTTP/2)
	streamID := frame.StreamID
	if streamID == 0 {
		// Default to stream ID 1 for raw gRPC frames converted to HTTP/2
		streamID = 1
	}
	flags := uint8(0) // No flags set

	h2Header := make([]byte, 9)
	// Length (24 bits, big-endian)
	h2Header[0] = byte(grpcPayloadLen >> 16)
	h2Header[1] = byte(grpcPayloadLen >> 8)
	h2Header[2] = byte(grpcPayloadLen)
	// Type: DATA = 0
	h2Header[3] = 0
	// Flags
	h2Header[4] = flags
	// Stream ID (31 bits, big-endian, R bit = 0)
	h2Header[5] = byte(streamID >> 24)
	h2Header[6] = byte(streamID >> 16)
	h2Header[7] = byte(streamID >> 8)
	h2Header[8] = byte(streamID)

	// Write HTTP/2 frame header
	if _, err := conn.Write(h2Header); err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "broken pipe") || strings.Contains(errStr, "connection reset") {
			// Connection was closed, return EOF-like error
			return io.EOF
		}
		return fmt.Errorf("failed to write HTTP/2 frame header: %w", err)
	}

	// Write HTTP/2 frame payload (gRPC payload)
	if len(grpcPayload) > 0 {
		if _, err := conn.Write(grpcPayload); err != nil {
			errStr := err.Error()
			if strings.Contains(errStr, "broken pipe") || strings.Contains(errStr, "connection reset") {
				// Connection was closed, return EOF-like error
				return io.EOF
			}
			return fmt.Errorf("failed to write HTTP/2 frame payload: %w", err)
		}
	}

	return nil
}

// writeRawGRPCFrame writes a raw gRPC frame (5-byte header format)
func writeRawGRPCFrame(conn net.Conn, frame *GRPCFrame) error {
	// Write frame header (5 bytes)
	header := make([]byte, 5)
	if frame.Compressed {
		header[0] = 0x01
	} else {
		header[0] = 0x00
	}
	binary.BigEndian.PutUint32(header[1:5], frame.Length)

	// Write header
	if _, err := conn.Write(header); err != nil {
		return err
	}

	// Write payload
	if len(frame.Data) > 0 {
		if _, err := conn.Write(frame.Data); err != nil {
			return err
		}
	}

	return nil
}

// ProxyState manages the state of the TCP proxy
type ProxyState struct {
	elementChain *element.RPCElementChain
	// Target server address for proxying (optional, can be configured via env)
	// Used only if SO_ORIGINAL_DST is unavailable
	targetAddr string
	// Connection counter for unique IDs
	connCounter uint64
	connMu      sync.Mutex
}

// Config holds the proxy configuration
type Config struct {
	Ports      []int
	TargetAddr string
	// Buffering Configuration
	BufferingEnabled bool
}

// DefaultConfig returns the default proxy configuration
func DefaultConfig() *Config {
	targetAddr := os.Getenv("TARGET_ADDR")
	if targetAddr == "" {
		targetAddr = "" // Empty by default - use iptables interception
	}

	return &Config{
		Ports:      []int{15002, 15006},
		TargetAddr: targetAddr,
	}
}

// getOriginalDestination retrieves the original destination address for a TCP connection
// that was redirected by iptables. Returns the address and true if available.
func getOriginalDestination(conn net.Conn) (string, bool) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return "", false
	}

	file, err := tcpConn.File()
	if err != nil {
		Debug("Failed to get file from connection", zap.Error(err))
		return "", false
	}
	defer file.Close()

	fd := file.Fd()

	// Try to get the original destination using SO_ORIGINAL_DST
	// This socket option is set by iptables REDIRECT target
	return getOriginalDestinationIPv4(fd)
}

// getOriginalDestinationIPv4 retrieves the original destination for IPv4 connections
func getOriginalDestinationIPv4(fd uintptr) (string, bool) {
	// For IPv4, SO_ORIGINAL_DST returns a sockaddr_in structure
	// Size of sockaddr_in: family (2) + port (2) + addr (4) + zero padding (8) = 16 bytes
	var sockaddr [128]byte
	size := uint32(len(sockaddr))

	// SO_ORIGINAL_DST is at IPPROTO_IP level, not SOL_SOCKET
	// This socket option is set by iptables REDIRECT target
	err := getSockopt(int(fd), syscall.IPPROTO_IP, unix.SO_ORIGINAL_DST, unsafe.Pointer(&sockaddr[0]), &size)
	if err != nil {
		Debug("Failed to get SO_ORIGINAL_DST", zap.Error(err))
		return "", false
	}

	// Parse sockaddr_in: [family(2)][port(2)][addr(4)][...]
	if size < 8 {
		return "", false
	}

	family := binary.LittleEndian.Uint16(sockaddr[0:2])
	if family != syscall.AF_INET {
		return "", false
	}

	port := binary.BigEndian.Uint16(sockaddr[2:4])
	ip := net.IPv4(sockaddr[4], sockaddr[5], sockaddr[6], sockaddr[7])

	return fmt.Sprintf("%s:%d", ip.String(), port), true
}

// getSockopt performs getsockopt syscall
func getSockopt(s, level, name int, val unsafe.Pointer, vallen *uint32) (err error) {
	_, _, e1 := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(s),
		uintptr(level),
		uintptr(name),
		uintptr(val),
		uintptr(unsafe.Pointer(vallen)),
		0,
	)
	if e1 != 0 {
		err = e1
	}
	return
}

// getLoggingConfig reads logging configuration from environment variables with defaults
func getLoggingConfig() *LoggingConfig {
	level := os.Getenv("LOG_LEVEL")
	if level == "" {
		level = "debug"
	}

	format := os.Getenv("LOG_FORMAT")
	if format == "" {
		format = "console"
	}

	return &LoggingConfig{
		Level:  level,
		Format: format,
	}
}

// getNextConnectionID generates a unique connection ID
func (s *ProxyState) getNextConnectionID() string {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.connCounter++
	return fmt.Sprintf("conn-%d", s.connCounter)
}

func main() {
	var (
		bufferingEnabled = flag.Bool("buffering", false, "Enable buffering mode (buffer packets until complete gRPC message)")
	)
	flag.Parse()

	// Initialize logging
	err := InitLogging(getLoggingConfig())
	if err != nil {
		panic(fmt.Sprintf("Failed to initialize logging: %v", err))
	}

	// 2. Populate Config
	config := &Config{
		Ports:            []int{15002, 15006},
		TargetAddr:       os.Getenv("TARGET_ADDR"),
		BufferingEnabled: *bufferingEnabled,
	}

	if config.BufferingEnabled {
		Info("Buffering Mode ENABLED (Wait for complete gRPC message)")
	} else {
		Info("Buffering Mode DISABLED (Streaming)")
	}

	Info("Starting bidirectional gRPC proxy on :15002 and :15006...")

	// Create element chain
	elementChain := element.NewRPCElementChain(
	// element.NewLoggingElement(true), // Enable verbose logging if needed
	)

	state := &ProxyState{
		elementChain: elementChain,
		targetAddr:   config.TargetAddr,
		connCounter:  0,
	}

	Info("Proxy target configured", zap.String("target", state.targetAddr))

	// Start proxy servers
	if err := startProxyServers(config, state); err != nil {
		Fatal("Failed to start proxy servers", zap.Error(err))
	}

	// Wait for shutdown signal
	waitForShutdown()
}

// startProxyServers starts TCP listeners on the configured ports
func startProxyServers(config *Config, state *ProxyState) error {
	var wg sync.WaitGroup
	errCh := make(chan error, len(config.Ports))

	for _, port := range config.Ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			if err := runProxyServer(p, state, config); err != nil {
				errCh <- fmt.Errorf("proxy server on port %d failed: %w", p, err)
			}
		}(port)
	}

	// Wait for all servers to start or fail
	wg.Wait()
	close(errCh)

	// Check for any startup errors
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// runProxyServer runs a single TCP proxy server on the specified port
func runProxyServer(port int, state *ProxyState, config *Config) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("failed to listen on TCP port %d: %w", port, err)
	}
	defer listener.Close()

	Info("Listening on TCP port", zap.Int("port", port))

	for {
		clientConn, err := listener.Accept()
		if err != nil {
			Error("Accept error", zap.Int("port", port), zap.Error(err))
			continue
		}

		go handleConnection(clientConn, state, config)
	}
}

// handleConnection processes a TCP connection and forwards traffic
func handleConnection(clientConn net.Conn, state *ProxyState, config *Config) {
	defer clientConn.Close()

	connID := state.getNextConnectionID()
	Info("New TCP connection",
		zap.String("connID", connID),
		zap.String("clientAddr", clientConn.RemoteAddr().String()),
		zap.String("localAddr", clientConn.LocalAddr().String()))

	// 1. Get Original Destination (Always done on raw connection)
	targetAddr := state.targetAddr
	if origDst, ok := getOriginalDestination(clientConn); ok {
		targetAddr = origDst
		Info("Using iptables original destination",
			zap.String("connID", connID),
			zap.String("original_dst", origDst),
			zap.String("clientAddr", clientConn.RemoteAddr().String()))
	} else if targetAddr == "" {
		Error("No target address available (neither SO_ORIGINAL_DST nor TARGET_ADDR)",
			zap.String("connID", connID))
		return
	}

	// Connect to target (Blind Forwarding - Forward Raw Bytes)
	var err error
	outboundConn, err := net.Dial("tcp", targetAddr)
	if err != nil {
		Warn("Failed to connect to target (TCP)", zap.Error(err))
		return
	}

	Info("Proxying Raw gRPC/TCP (Blind Forwarding)", zap.String("connID", connID))

	defer outboundConn.Close()

	// 3. Start Bi-directional Stream
	ctx := context.Background()
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		handleTCPStream(clientConn, outboundConn, state, ctx, true, connID, targetAddr, config.BufferingEnabled)
	}()

	go func() {
		defer wg.Done()
		handleTCPStream(outboundConn, clientConn, state, ctx, false, connID, targetAddr, config.BufferingEnabled)
	}()

	wg.Wait()
	Debug("Connection closed", zap.String("connID", connID))
}

// processDataThroughElementChain processes gRPC data through the element chain
// Returns verdict and whether the data should be forwarded (false if dropped)
func processDataThroughElementChain(ctx context.Context, state *ProxyState, connID string, data []byte, isRequest bool, remoteAddr, targetAddr string) (element.Verdict, []byte, bool) {
	// Create a copy of the data for processing
	dataCopy := make([]byte, len(data))
	copy(dataCopy, data)

	// Create HTTP2RPCContext for element chain processing
	// Note: We're using HTTP2RPCContext for gRPC messages over TCP
	rpcCtx := &element.HTTP2RPCContext{
		Headers:    make(element.Headers),
		Payload:    dataCopy,
		IsRequest:  isRequest,
		RemoteAddr: remoteAddr,
	}

	// Process through element chain
	var verdict element.Verdict
	var err error
	if isRequest {
		verdict, _, err = state.elementChain.ProcessRequest(ctx, rpcCtx)
	} else {
		verdict, _, err = state.elementChain.ProcessResponse(ctx, rpcCtx)
	}

	if err != nil {
		Error("Error processing data through element chain",
			zap.String("connID", connID),
			zap.Bool("isRequest", isRequest),
			zap.Error(err))
		// On error, pass through (don't drop)
		return element.VerdictPass, data, true
	}

	if verdict == element.VerdictDrop {
		Debug("Data dropped by element chain",
			zap.String("connID", connID),
			zap.Bool("isRequest", isRequest),
			zap.String("verdict", verdict.String()))
		return element.VerdictDrop, nil, false
	}

	// Return the potentially modified data
	return element.VerdictPass, rpcCtx.Payload, true
}

// handleTCPStream processes TCP data in one direction
func handleTCPStream(srcConn net.Conn, dstConn net.Conn, state *ProxyState, ctx context.Context, isRequest bool, connID, targetAddr string, buffering bool) {
	if buffering {
		handleBufferedTCPStream(srcConn, dstConn, state, ctx, isRequest, connID, targetAddr)
		return
	}

	buffer := make([]byte, DefaultBufferSize)
	direction := "request"
	if !isRequest {
		direction = "response"
	}

	for {
		n, err := srcConn.Read(buffer)
		if err != nil {
			if err != io.EOF {
				Debug("Read error",
					zap.String("connID", connID),
					zap.String("direction", direction),
					zap.Error(err))
			}
			return
		}

		if n == 0 {
			continue
		}

		data := buffer[:n]
		Debug("Received gRPC/TCP data",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.Int("dataLen", n),
			zap.String("payload", string(data)))

		// Process through element chain
		verdict, processedData, shouldForward := processDataThroughElementChain(
			ctx, state, connID, data, isRequest,
			srcConn.RemoteAddr().String(), targetAddr)

		if !shouldForward {
			// Data was dropped by element chain
			Debug("Data dropped, not forwarding",
				zap.String("connID", connID),
				zap.String("direction", direction),
				zap.String("verdict", verdict.String()))
			continue
		}

		// Forward processed data to destination
		if len(processedData) > 0 {
			written, err := dstConn.Write(processedData)
			if err != nil {
				Error("Write error",
					zap.String("connID", connID),
					zap.String("direction", direction),
					zap.Error(err))
				return
			}
			if written != len(processedData) {
				Warn("Partial write",
					zap.String("connID", connID),
					zap.String("direction", direction),
					zap.Int("expected", len(processedData)),
					zap.Int("written", written))
			}
			Debug("Forwarded gRPC/TCP data",
				zap.String("connID", connID),
				zap.String("direction", direction),
				zap.Int("dataLen", len(processedData)),
				zap.String("payload", string(processedData)))
		}
	}
}

// handleBufferedTCPStream processes TCP data in buffering mode (waiting for full gRPC message)
func handleBufferedTCPStream(srcConn net.Conn, dstConn net.Conn, state *ProxyState, ctx context.Context, isRequest bool, connID, targetAddr string) {
	direction := "request"
	if !isRequest {
		direction = "response"
	}

	Info("Starting buffered TCP stream handler",
		zap.String("connID", connID),
		zap.String("direction", direction),
		zap.String("srcAddr", srcConn.RemoteAddr().String()),
		zap.String("dstAddr", dstConn.RemoteAddr().String()),
		zap.String("targetAddr", targetAddr))

	// Create gRPC frame reader to handle gRPC framing
	frameReader := NewGRPCFrameReader(srcConn)
	Debug("Created gRPC frame reader",
		zap.String("connID", connID),
		zap.String("direction", direction))

	// Track frame count per connection
	frameCount := 0
	// Track HTTP/2 mode (will be set after first frame read)
	isHTTP2 := false
	http2PrefaceWritten := false

	for {
		Debug("Attempting to read gRPC frame",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.Int("previousFrameCount", frameCount))

		// ReadFrame attempts to read a complete gRPC frame (header + payload)
		// It returns nil if the frame is incomplete (need more data)
		var frame *GRPCFrame
		var err error

		// ReadFrame with forwarding enabled for HTTP/2 control frames
		frame, err = frameReader.ReadFrame(dstConn)

		// Check if we detected HTTP/2 after this read
		if !isHTTP2 && frameReader.IsHTTP2() {
			isHTTP2 = true
			Info("Detected HTTP/2 mode for this connection direction",
				zap.String("connID", connID),
				zap.String("direction", direction))
		}

		if err != nil {
			if err == io.EOF {
				Info("Connection closed (EOF)",
					zap.String("connID", connID),
					zap.String("direction", direction),
					zap.Int("totalFramesProcessed", frameCount))
			} else if err == io.ErrUnexpectedEOF {
				Warn("Connection closed unexpectedly (partial frame)",
					zap.String("connID", connID),
					zap.String("direction", direction),
					zap.Int("totalFramesProcessed", frameCount),
					zap.Error(err))
			} else {
				// Check if this is an HTTP/2 detection error
				errStr := err.Error()
				if strings.Contains(errStr, "HTTP/2") {
					Warn("HTTP/2 detected in buffering mode - buffering mode requires raw gRPC frames, not HTTP/2 wrapped frames",
						zap.String("connID", connID),
						zap.String("direction", direction),
						zap.String("suggestion", "Consider disabling buffering mode for gRPC over HTTP/2"),
						zap.Int("totalFramesProcessed", frameCount),
						zap.Error(err))
				} else {
					Error("ReadFrame error",
						zap.String("connID", connID),
						zap.String("direction", direction),
						zap.Int("totalFramesProcessed", frameCount),
						zap.Error(err))
				}
			}
			Info("Exiting buffered TCP stream handler",
				zap.String("connID", connID),
				zap.String("direction", direction),
				zap.Int("totalFramesProcessed", frameCount))
			return
		}

		// If frame is nil, it means we have a partial frame, continue waiting
		// Note: This should not happen with the updated ReadFrame implementation
		// which returns errors instead of nil for EOF cases
		if frame == nil {
			Debug("Partial frame received, waiting for more data",
				zap.String("connID", connID),
				zap.String("direction", direction))
			continue
		}

		// Increment frame count
		frameCount++

		// Log complete gRPC message
		Info("Received Complete gRPC Message",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.Bool("compressed", frame.Compressed),
			zap.Uint32("length", frame.Length),
			zap.Int("frameCount", frameCount),
			zap.Int("packetCount", frame.PacketCount),
			zap.Int("dataSize", len(frame.Data)))

		Debug("Processing gRPC message through element chain",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.Int("frameCount", frameCount),
			zap.Int("dataSize", len(frame.Data)))

		// Process complete gRPC message through element chain
		verdict, processedData, shouldForward := processDataThroughElementChain(
			ctx, state, connID, frame.Data, isRequest,
			srcConn.RemoteAddr().String(), targetAddr)

		Debug("Element chain processing completed",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.String("verdict", verdict.String()),
			zap.Bool("shouldForward", shouldForward),
			zap.Int("originalDataSize", len(frame.Data)),
			zap.Int("processedDataSize", len(processedData)),
			zap.Int("frameCount", frameCount))

		if !shouldForward {
			Info("gRPC Message dropped by element chain",
				zap.String("connID", connID),
				zap.String("direction", direction),
				zap.String("verdict", verdict.String()),
				zap.Int("frameCount", frameCount),
				zap.Int("droppedDataSize", len(frame.Data)))
			continue
		}

		// Create a new frame with processed data (preserve compression flag and stream ID)
		processedFrame := &GRPCFrame{
			Compressed: frame.Compressed,
			Length:     uint32(len(processedData)),
			Data:       processedData,
			StreamID:   frame.StreamID, // Preserve stream ID for HTTP/2
		}

		Debug("Preparing to write processed frame",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.Bool("compressed", processedFrame.Compressed),
			zap.Uint32("frameLength", processedFrame.Length),
			zap.Int("dataSize", len(processedData)),
			zap.Int("frameCount", frameCount))

		// Send the processed frame (write HTTP/2 frames if in HTTP/2 mode)
		if err := WriteFrame(dstConn, processedFrame, isHTTP2, &http2PrefaceWritten); err != nil {
			// Check if this is a connection closure (EOF or broken pipe)
			if err == io.EOF {
				Info("Connection closed while writing frame (EOF)",
					zap.String("connID", connID),
					zap.String("direction", direction),
					zap.Int("frameCount", frameCount),
					zap.Int("totalFramesProcessed", frameCount))
			} else {
				errStr := err.Error()
				if strings.Contains(errStr, "broken pipe") || strings.Contains(errStr, "connection reset") {
					Info("Connection closed while writing frame",
						zap.String("connID", connID),
						zap.String("direction", direction),
						zap.Int("frameCount", frameCount),
						zap.Int("totalFramesProcessed", frameCount),
						zap.Error(err))
				} else {
					Error("WriteFrame error",
						zap.String("connID", connID),
						zap.String("direction", direction),
						zap.Int("frameCount", frameCount),
						zap.Uint32("frameLength", processedFrame.Length),
						zap.Int("dataSize", len(processedData)),
						zap.Error(err))
				}
			}
			return
		}

		Info("Forwarded gRPC Message",
			zap.String("connID", connID),
			zap.String("direction", direction),
			zap.Int("dataLen", len(processedData)),
			zap.Uint32("frameLength", processedFrame.Length),
			zap.Bool("compressed", processedFrame.Compressed),
			zap.Int("frameCount", frameCount),
			zap.Int("originalDataSize", len(frame.Data)),
			zap.Int("processedDataSize", len(processedData)))
	}
}

// waitForShutdown waits for a shutdown signal
func waitForShutdown() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	Info("Shutting down proxy...")
}
