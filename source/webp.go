package source

import (
	"bytes"
	"image"

	_ "golang.org/x/image/webp"
)

// decodeImage decodes a page image. Lossy WebP stores its colors in the
// limited range (luma 16-235), but the Go decoder hands them over as the full
// range YCbCr used by JPEG, which turns white into gray and black into dark
// gray, so they are expanded here.
func decodeImage(contents []byte) (image.Image, string, error) {
	img, format, err := image.Decode(bytes.NewReader(contents))
	if err != nil || format != "webp" {
		return img, format, err
	}

	switch m := img.(type) {
	case *image.YCbCr:
		expandLimitedRange(m)
	case *image.NYCbCrA:
		expandLimitedRange(&m.YCbCr)
	}
	return img, format, nil
}

// expandLimitedRange converts img in place from limited range (luma 16-235,
// chroma 16-240) to full range.
func expandLimitedRange(img *image.YCbCr) {
	var luma, chroma [256]uint8
	for i := range luma {
		luma[i] = scaleRange(i, 16, 219, 0)
		chroma[i] = scaleRange(i, 128, 224, 128)
	}

	for i, v := range img.Y {
		img.Y[i] = luma[v]
	}
	for i, v := range img.Cb {
		img.Cb[i] = chroma[v]
	}
	for i, v := range img.Cr {
		img.Cr[i] = chroma[v]
	}
}

// scaleRange stretches the distance of v from zero, where span steps become
// 255, and puts it around newZero.
func scaleRange(v, zero, span, newZero int) uint8 {
	d := (v - zero) * 255
	if d < 0 {
		d -= span / 2
	} else {
		d += span / 2
	}
	return uint8(minInt(maxInt(d/span+newZero, 0), 255))
}
