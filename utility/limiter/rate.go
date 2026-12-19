package limiter

import (
	"context"
	"io"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/time/rate"
)

type Writer struct {
	writer  buf.Writer
	limiter *rate.Limiter
	w       io.Writer
}

func (l *Limiter) RateWriter(writer buf.Writer, limiter *rate.Limiter) buf.Writer {
	return &Writer{
		writer:  writer,
		limiter: limiter,
	}
}

func (w *Writer) Close() error {
	return common.Close(w.writer)
}

func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	ctx := context.Background()
	if err := waitBytes(ctx, w.limiter, int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	return w.writer.WriteMultiBuffer(mb)
}

type rateReader struct {
	buf.Reader
	ctx    context.Context
	bucket *rate.Limiter
}

func RateReader(ctx context.Context, r buf.Reader, bucket *rate.Limiter) buf.Reader {
	return &rateReader{Reader: r, ctx: ctx, bucket: bucket}
}

func (r *rateReader) Interrupt() { common.Interrupt(r.Reader) }

func (r *rateReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if e := waitBytes(r.ctx, r.bucket, int(mb.Len())); e != nil {
		buf.ReleaseMulti(mb)
		return nil, e
	}
	return mb, err
}

func waitBytes(ctx context.Context, b *rate.Limiter, n int) error {
	for n > 0 {
		part := min(n, b.Burst())
		if part <= 0 {
			return io.ErrShortWrite
		}
		if err := b.WaitN(ctx, part); err != nil {
			return err
		}
		n -= part
	}
	return nil
}
