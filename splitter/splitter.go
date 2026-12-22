// Package splitter finds page boundaries in a tall image made of manga pages
// stacked on top of each other with no gap between them.
package splitter

import (
	"image"
	"image/color"
	"math"
	"sort"
)

// minPiece is the smallest page height kept on its own; shorter pieces are
// merged into their neighbour so no pixel is lost.
const minPiece = 50

// Result of a page height detection.
type Result struct {
	// PageHeight is the detected page height in pixels.
	PageHeight int
	// Offset is the first seam when the strip starts mid-page, 0 otherwise.
	Offset int
	// Score tells how much PageHeight stands out among the candidates.
	Score float64
	// Reliable is false when no page height clearly fits the image.
	Reliable bool
	// Cuts are the page boundaries, from 0 to the image height.
	Cuts []int
}

// Detect looks for the page height that best explains the seams of img.
//
// Inside a page, neighbour rows look alike; across a seam they do not, and a
// seam between two white margins always falls on a flat row. Panel borders
// also create jumps, but only the right height hits a seam on every page, so
// it wins on average.
func Detect(img image.Image) Result {
	return DetectParts([]image.Image{img})
}

// DetectParts is Detect for a strip sent as several images of the same width
// stacked in order, like a chapter cut in parts by size. The page height is
// found once for the whole strip and the cuts are rows of the whole strip,
// so a page may span two parts.
func DetectParts(parts []image.Image) Result {
	w, h := parts[0].Bounds().Dx(), 0
	for _, p := range parts {
		h += p.Bounds().Dy()
	}
	s := seamSignal(parts...)

	tol := func(H int) float64 { return math.Max(4, float64(H)*0.01) }
	exact := func(H int) bool {
		r := h % H
		return float64(minInt(r, H-r)) <= tol(H)
	}

	var heights, offsets, plateaus []int
	var scores []float64
	var anchored []bool
	for H := w; H <= 2*w; H++ {
		n := h / H
		if n < 2 {
			continue
		}
		mean := make([]float64, H)
		for k := 0; k < n; k++ {
			row := s[k*H : (k+1)*H]
			for off, v := range row {
				mean[off] += v
			}
		}
		for off := range mean {
			mean[off] /= float64(n)
		}
		// row 0 of the strip is not an informative seam; use only inner ones
		col0 := 0.0
		for k := 1; k < n; k++ {
			col0 += s[k*H]
		}
		col0 /= float64(n - 1)
		mean[0] = col0

		score := maxFloat(mean)
		// exact multiple whose top matches: the grid starts at the top and
		// competes with that grid's score, not with the best possible phase
		isAnchored := exact(H) && (col0 >= score-0.05 || col0 >= 0.85)
		off, plateau := 0, 0
		if isAnchored {
			score = col0
		} else {
			marked := make([]bool, H)
			for i, v := range mean {
				marked[i] = v >= score-0.02
			}
			off, plateau = widestPlateau(marked)
		}
		heights = append(heights, H)
		offsets = append(offsets, off)
		plateaus = append(plateaus, plateau)
		scores = append(scores, score)
		anchored = append(anchored, isAnchored)
	}
	if len(heights) == 0 {
		return Result{Cuts: []int{0, h}}
	}

	// a grid from the top that closes the strip in whole pages and lands on a
	// seam at every page boundary is the answer, even when flat margins give
	// other heights a better best phase; with several, the most pages wins,
	// since a multiple of the page height hits only some of the seams
	if H, ok := seamGrid(s, w, h); ok {
		cuts := []int{0}
		for y := H; y < h-2; y += H {
			cuts = append(cuts, y)
		}
		cuts = append(cuts, h)
		return Result{PageHeight: H, Score: 0, Reliable: true, Cuts: mergeSmallPieces(cuts, h)}
	}

	best := maxFloat(scores)
	var tied []int
	for i, v := range scores {
		if v >= best-0.03 {
			tied = append(tied, i)
		}
	}
	chosen := -1
	for _, i := range tied {
		// prefer the height that closes the strip in whole pages
		if anchored[i] && (chosen < 0 || scores[i] > scores[chosen]) {
			chosen = i
		}
	}
	if chosen < 0 {
		// no exact multiple: the right height keeps the margins aligned the
		// longest, so its plateau is the widest
		for _, i := range tied {
			if chosen < 0 || plateaus[i] > plateaus[chosen] ||
				(plateaus[i] == plateaus[chosen] && scores[i] > scores[chosen]) {
				chosen = i
			}
		}
	}

	H, off := heights[chosen], offsets[chosen]
	start := off
	if start == 0 {
		start = H
	}
	hits, seams := 0, 0
	for y := start; y < h-1; y += H {
		seams++
		if s[y] >= 0.5 {
			hits++
		}
	}
	hitRate := 0.0
	if seams > 0 {
		hitRate = float64(hits) / float64(seams)
	}
	score := scores[chosen] / (median(scores) + 1e-6)
	// a short strip has too few samples for the score; there, closing in
	// whole pages with matching seams is enough
	reliable := score >= 1.3 || (anchored[chosen] && hitRate >= 0.85)

	cuts := []int{0}
	for y := start; y < h; y += H {
		cuts = append(cuts, y)
	}
	cuts = append(cuts, h)

	return Result{
		PageHeight: H,
		Offset:     off,
		Score:      score,
		Reliable:   reliable,
		Cuts:       mergeSmallPieces(cuts, h),
	}
}

// seamSignal returns, per row, 0..1 for how much it looks like a seam: a
// capped jump from the previous row, or 1 for a flat row. The cap keeps a
// single panel border from outweighing many seams.
func seamSignal(parts ...image.Image) []float64 {
	diff, flat := rowStats(parts...)
	base := median(diff) + 1
	s := make([]float64, len(diff))
	for y := range s {
		s[y] = math.Min(diff[y]/base, 8) / 8
		if flat[y] {
			s[y] = 1
		}
	}
	return s
}

// rowStats returns, per row of the parts stacked in order, the mean absolute
// jump from the previous row and whether the row is flat (low standard
// deviation).
func rowStats(parts ...image.Image) (diff []float64, flat []bool) {
	w := parts[0].Bounds().Dx()
	prev := make([]float64, w)
	cur := make([]float64, w)
	y := 0
	for _, img := range parts {
		b := img.Bounds()
		for row := b.Min.Y; row < b.Max.Y; row++ {
			grayRow(img, row, cur)
			sum, sumSq, jump := 0.0, 0.0, 0.0
			for x, v := range cur {
				sum += v
				sumSq += v * v
				if y > 0 {
					jump += math.Abs(v - prev[x])
				}
			}
			mean := sum / float64(w)
			variance := sumSq/float64(w) - mean*mean
			flat = append(flat, math.Sqrt(math.Max(variance, 0)) < 6)
			diff = append(diff, jump/float64(w))
			prev, cur = cur, prev
			y++
		}
	}
	return diff, flat
}

// grayRow writes the luma of row y into out. JPEGs are read straight from
// the Y channel; everything else goes through the ITU-R 601 weights.
func grayRow(img image.Image, y int, out []float64) {
	minX := img.Bounds().Min.X
	if ycc, ok := img.(*image.YCbCr); ok {
		for x := range out {
			out[x] = float64(ycc.Y[ycc.YOffset(minX+x, y)])
		}
		return
	}
	for x := range out {
		r, g, b, a := img.At(minX+x, y).RGBA()
		if a < 0xffff {
			// transparency over a white background
			bg := uint32(0xffff - a)
			r, g, b = r+bg, g+bg, b+bg
		}
		out[x] = float64(color.GrayModel.Convert(color.RGBA64{
			R: uint16(minU32(r, 0xffff)), G: uint16(minU32(g, 0xffff)), B: uint16(minU32(b, 0xffff)), A: 0xffff,
		}).(color.Gray).Y)
	}
}

// widestPlateau returns the centre and length of the longest run of marked
// entries, wrapping around the end.
func widestPlateau(marked []bool) (centre, length int) {
	n := len(marked)
	start := -1
	for i, m := range marked {
		if !m {
			start = i + 1 // begin right after a gap
			break
		}
	}
	if start < 0 {
		return 0, n
	}
	run := 0
	for j := 0; j <= n; j++ {
		if j < n && marked[(start+j)%n] {
			run++
			continue
		}
		if run > length {
			centre, length = (start+j-run+run/2)%n, run
		}
		run = 0
	}
	return centre, length
}

// mergeSmallPieces drops cuts that would leave a piece shorter than
// minPiece, merging it into its neighbour.
func mergeSmallPieces(cuts []int, h int) []int {
	sorted := append([]int(nil), cuts...)
	sort.Ints(sorted)
	kept := []int{0}
	for _, c := range sorted {
		if c-kept[len(kept)-1] >= minPiece && h-c >= minPiece {
			kept = append(kept, c)
		}
	}
	return append(kept, h)
}

func median(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func maxFloat(values []float64) float64 {
	m := math.Inf(-1)
	for _, v := range values {
		m = math.Max(m, v)
	}
	return m
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func minU32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

// seamGrid finds the smallest page height whose grid from the top closes the
// strip in whole pages, give or take 2px in all, and hits a seam at each of
// at least two inner page boundaries. Only a few heights close the strip, so
// a grid hitting every boundary by chance is unlikely.
func seamGrid(s []float64, w, h int) (int, bool) {
	for H := w; H <= 2*w; H++ {
		n := int(math.Round(float64(h) / float64(H)))
		if n < 3 || absInt(n*H-h) > 2 {
			continue
		}
		hit := true
		for k := 1; k < n && hit; k++ {
			hit = isSeam(s, k*H)
		}
		if hit {
			return H, true
		}
	}
	return 0, false
}

func absInt(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// isSeam tells whether row y looks like a page boundary: a strong jump or flat
// row, or, when the art runs to the page edge, a clear jump standing above the
// two rows on each side.
func isSeam(s []float64, y int) bool {
	if s[y] >= 0.5 {
		return true
	}
	if s[y] < 0.25 {
		return false
	}
	for d := 1; d <= 2; d++ {
		if (y-d >= 0 && s[y-d] >= s[y]) || (y+d < len(s) && s[y+d] >= s[y]) {
			return false
		}
	}
	return true
}
