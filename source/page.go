package source

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"image"
	"image/draw"
	_ "image/gif"
	"image/jpeg"
	"image/png"
	"io"
	mathrand "math/rand"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/metafates/mangal/constant"
	"github.com/metafates/mangal/log"
	"github.com/metafates/mangal/network"
	"github.com/metafates/mangal/splitter"
	"github.com/metafates/mangal/util"
)

// Page represents a page in a chapter
type Page struct {
	// URL of the page. Used to download the page.
	URL string `json:"url" jsonschema:"description=URL of the page. Used to download the image."`
	// Index of the page in the chapter.
	Index uint16 `json:"index" jsonschema:"description=Index of the page in the chapter."`
	// Extension of the page image.
	Extension string `json:"extension" jsonschema:"description=Extension of the page image."`
	// Size of the page in bytes
	Size uint64 `json:"-"`
	// Contents of the page
	Contents *bytes.Buffer `json:"-"`
	// Chapter that the page belongs to.
	Chapter *Chapter `json:"-"`
}

func (p *Page) request() (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, p.URL, nil)
	if err != nil {
		log.Error(err)
		return nil, err
	}

	req.Header.Set("Referer", p.Chapter.URL)
	req.Header.Set("User-Agent", constant.UserAgent)
	return req, nil
}

// pageRetryDelays are the waits before each new attempt of a page download
// that failed with a transientError. Up to half of each wait is added at
// random, so pages that failed together don't all retry at once.
var pageRetryDelays = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second}

// transientError is a page download failure that may succeed if tried again,
// like the KLManga image server answering "Expired" while under load.
type transientError struct {
	err error
}

func (e *transientError) Error() string { return e.err.Error() }

func (e *transientError) Unwrap() error { return e.err }

// Download Page contents.
func (p *Page) Download() error {
	if p.URL == "" {
		log.Warnf("Page #%d has no URL", p.Index)
		return nil
	}

	for attempt := 0; ; attempt++ {
		err := p.download()

		var transient *transientError
		if err == nil || !errors.As(err, &transient) || attempt == len(pageRetryDelays) {
			return err
		}

		delay := pageRetryDelays[attempt]
		if delay > 0 {
			delay += time.Duration(mathrand.Int63n(int64(delay)/2 + 1))
		}
		log.Warnf("Page #%d: %s, trying again in %s", p.Index, err, delay)
		time.Sleep(delay)
	}
}

func (p *Page) download() error {
	log.Tracef("Downloading page #%d (%s)", p.Index, p.URL)

	req, err := p.request()
	if err != nil {
		return err
	}

	var resp *http.Response
	if p.Chapter.Manga.Source.Name() == "KLManga" {
		client := http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
				},
				MaxIdleConns:          100,
				MaxIdleConnsPerHost:   100,
				MaxConnsPerHost:       200,
				IdleConnTimeout:       30 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
				ExpectContinueTimeout: 30 * time.Second,
			},
		}
		resp, err = client.Do(req)
	} else if p.Chapter.Manga.Source.Name() == "MangaHub" {
		client := http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MaxVersion: tls.VersionTLS12,
				},
				MaxIdleConns:          100,
				MaxIdleConnsPerHost:   100,
				MaxConnsPerHost:       200,
				IdleConnTimeout:       30 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
				ExpectContinueTimeout: 30 * time.Second,
			},
		}

		header := http.Header{}
		header.Set("Content-Type", "application/json")
		header.Set("Accept", "application/json")
		header.Set("Origin", "https://mangahub.io")
		header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:30.0) Gecko/20100101 Firefox/30.0")

		var uuid string
		uuid, err = generateUUID()
		if err != nil {
			return err
		}
		header.Set("x-mhub-access", uuid)
		resp, err = client.Do(req)
	} else {
		resp, err = network.Client.Do(req)
	}
	if err != nil {
		log.Error(err)
		return err
	}

	defer util.Ignore(resp.Body.Close)

	if resp.StatusCode != http.StatusOK {
		err = errors.New("http error: " + resp.Status)
		log.Error(err)
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
			return &transientError{err}
		}
		return err
	}

	if resp.ContentLength == 0 {
		err = errors.New("http error: nothing was returned")
		log.Error(err)
		return err
	}

	var (
		buf           []byte
		contentLength int64
	)

	// if the content length is unknown
	if resp.ContentLength == -1 {
		buf, err = io.ReadAll(resp.Body)
		contentLength = int64(len(buf))
	} else {
		contentLength = resp.ContentLength
		buf = make([]byte, resp.ContentLength)
		_, err = io.ReadFull(resp.Body, buf)
	}

	if err != nil {
		return err
	}

	if err = notAnImage(buf); err != nil {
		err = fmt.Errorf("page #%d (%s): %w", p.Index, p.URL, err)
		log.Error(err)
		return &transientError{err}
	}

	p.Contents = bytes.NewBuffer(buf)
	p.Size = uint64(util.Max(contentLength, 0))

	if p.Extension == "" {
		p.Extension = extensionFromContents(buf)
	}

	log.Tracef("Page #%d downloaded", p.Index)
	return nil
}

// Close closes the page contents.
func (p *Page) Close() error {
	return nil
}

// Read reads from the page contents.
func (p *Page) Read(b []byte) (int, error) {
	log.Tracef("Reading page contents #%d", p.Index)
	if p.Contents == nil {
		err := errors.New("page not downloaded")
		log.Error(err)
		return 0, err
	}

	return p.Contents.Read(b)
}

// Filename generates a filename for the page.
func (p *Page) Filename() (filename string) {
	filename = fmt.Sprintf("%d%s", p.Index, p.Extension)
	filename = util.PadZero(filename, 10)

	return
}

func (p *Page) Source() Source {
	return p.Chapter.Source()
}

// SplitMergedPage splits an image made of several pages stacked vertically.
// The page count in the URL (merged_1-18.jpg) wins; without it the page
// height is detected from the image, but only when detect is true.
func (p *Page) SplitMergedPage(detect bool) ([]*Page, error) {
	if p.Contents == nil {
		return []*Page{p}, nil
	}

	pagesCount, countErr := pagesFromURL(p.URL)
	if countErr == nil && pagesCount <= 1 {
		return []*Page{p}, nil
	}
	if countErr != nil && !detect {
		return []*Page{p}, nil
	}

	img, format, err := decodeImage(p.Contents.Bytes())
	if err != nil {
		return nil, err
	}

	height := img.Bounds().Dy()
	var cuts []int
	if countErr == nil {
		sliceHeight := height / pagesCount
		if sliceHeight == 0 {
			return []*Page{p}, nil
		}
		for i := 0; i < pagesCount; i++ {
			cuts = append(cuts, i*sliceHeight)
		}
		cuts = append(cuts, height)
	} else {
		r := splitter.Detect(img)
		if !r.Reliable {
			log.Warnf("Page #%d: no page height fits the image, keeping it unsplit (%s)", p.Index, p.URL)
			return []*Page{p}, nil
		}
		log.Infof("Page #%d: detected page height %dpx, splitting into %d pages", p.Index, r.PageHeight, len(r.Cuts)-1)
		cuts = r.Cuts
	}

	return p.splitAt(img, format, cuts)
}

// stripMinRatio is how many times taller than wide an image must be to be
// taken as several pages stacked, well above a single page (~1.4).
const stripMinRatio = 3

// isStrip tells whether the page looks like several pages stacked vertically.
func (p *Page) isStrip() bool {
	if p.Contents == nil {
		return false
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(p.Contents.Bytes()))
	if err != nil || cfg.Width == 0 {
		return false
	}
	return cfg.Height > stripMinRatio*cfg.Width
}

// splitAt cuts img at the given rows, from 0 to its height, one page per piece.
func (p *Page) splitAt(img image.Image, format string, cuts []int) ([]*Page, error) {
	b := img.Bounds()
	width := b.Dx()

	var pages []*Page
	index := p.Index

	for i := 0; i+1 < len(cuts); i++ {
		y, h := cuts[i], cuts[i+1]-cuts[i]

		sub := image.NewRGBA(image.Rect(0, 0, width, h))
		draw.Draw(
			sub,
			sub.Bounds(),
			img,
			image.Point{X: b.Min.X, Y: b.Min.Y + y},
			draw.Src,
		)

		var (
			buf bytes.Buffer
			err error
		)
		switch format {
		case "png":
			err = png.Encode(&buf, sub)
		default:
			err = jpeg.Encode(&buf, sub, &jpeg.Options{Quality: 95})
		}
		if err != nil {
			return nil, err
		}

		newPage := &Page{
			Index:     index,
			URL:       p.URL,
			Chapter:   p.Chapter,
			Contents:  &buf,
			Size:      uint64(buf.Len()),
			Extension: p.Extension,
		}

		pages = append(pages, newPage)
		index++
	}

	return pages, nil
}

func generateUUID() (string, error) {
	var uuid [16]byte
	_, err := rand.Read(uuid[:])
	if err != nil {
		return "", err
	}

	// Set version (4 bits) and variant (2 bits) according to the UUID v4 specification
	uuid[6] = (uuid[6] & 0x0F) | 0x40 // version 4
	uuid[8] = (uuid[8] & 0x3F) | 0x80 // variant 1

	// Format the UUID as a string
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%12x", uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:]), nil
}

func extensionFromContents(contents []byte) string {
	switch http.DetectContentType(contents) {
	case "image/jpeg":
		return ".jpg"
	case "image/png":
		return ".png"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "image/bmp":
		return ".bmp"
	default:
		return ""
	}
}

// notAnImage rejects contents that are text, like an error message or an HTML
// page served with status 200, and files that start with a block of zeros,
// broken on the server. Unknown binary formats are let through.
func notAnImage(contents []byte) error {
	header := contents[:util.Min(len(contents), 512)]
	if len(header) > 0 && len(bytes.Trim(header, "\x00")) == 0 {
		return errors.New("not an image, the file is filled with zeros")
	}

	contentType := http.DetectContentType(contents)
	if !strings.HasPrefix(contentType, "text/") {
		return nil
	}

	snippet := strings.TrimSpace(string(contents[:util.Min(len(contents), 64)]))
	return fmt.Errorf("not an image, got %s: %q", contentType, snippet)
}

func pagesFromURL(u string) (int, error) {
	// matches: merged_1-18.jpg / merged_35-68.jpeg / merged_1-18.png
	// the numbers are the first and last page, so later parts of a chapter
	// (merged_35-68) hold last - first + 1 pages
	re := regexp.MustCompile(`merged_(\d+)-(\d+)\.`)

	m := re.FindStringSubmatch(u)
	if len(m) != 3 {
		return 0, fmt.Errorf("page count not found in url")
	}

	first, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, err
	}
	last, err := strconv.Atoi(m[2])
	if err != nil {
		return 0, err
	}
	if last < first {
		return 0, fmt.Errorf("page range %d-%d in url ends before it starts", first, last)
	}

	return last - first + 1, nil
}

// joinPagesCutBetweenParts flattens the pages split from each image of a
// chapter. Some sources cut a chapter in parts (Chapter_part1.jpg,
// Chapter_part2.jpg) without minding the pages, so the last piece of a part
// and the first piece of the next one are the same page; when both are short
// and add up to a page height, they are stacked back into one page.
func joinPagesCutBetweenParts(groups [][]*Page) ([]*Page, error) {
	pageHeight := commonPageHeight(groups)

	var pages []*Page
	for i, group := range groups {
		if i > 0 && pageHeight > 0 && len(group) > 1 && len(groups[i-1]) > 1 && len(pages) > 0 {
			last := pages[len(pages)-1]
			joined, ok, err := joinCutPage(last, group[0], pageHeight)
			if err != nil {
				return nil, err
			}
			if ok {
				log.Infof("Page #%d: joined the page cut between two images", last.Index)
				pages[len(pages)-1] = joined
				group = group[1:]
			}
		}
		pages = append(pages, group...)
	}

	return pages, nil
}

// commonPageHeight is the most frequent height among the pages split from
// strips, or 0 when no image was split.
func commonPageHeight(groups [][]*Page) int {
	counts := map[int]int{}
	best := 0
	for _, group := range groups {
		if len(group) < 2 {
			continue
		}
		for _, p := range group {
			_, h, ok := pageSize(p)
			if !ok {
				continue
			}
			counts[h]++
			if counts[h] > counts[best] || (counts[h] == counts[best] && h > best) {
				best = h
			}
		}
	}
	return best
}

// joinCutPage stacks top over bottom when both are shorter than pageHeight,
// share the width and add up to pageHeight.
func joinCutPage(top, bottom *Page, pageHeight int) (*Page, bool, error) {
	topW, topH, ok1 := pageSize(top)
	bottomW, bottomH, ok2 := pageSize(bottom)
	if !ok1 || !ok2 || topW != bottomW || topH >= pageHeight || bottomH >= pageHeight {
		return nil, false, nil
	}
	tol := pageHeight / 100
	if tol < 4 {
		tol = 4
	}
	if diff := topH + bottomH - pageHeight; diff < -tol || diff > tol {
		return nil, false, nil
	}

	topImg, format, err := decodeImage(top.Contents.Bytes())
	if err != nil {
		return nil, false, err
	}
	bottomImg, _, err := decodeImage(bottom.Contents.Bytes())
	if err != nil {
		return nil, false, err
	}

	img := image.NewRGBA(image.Rect(0, 0, topW, topH+bottomH))
	draw.Draw(img, image.Rect(0, 0, topW, topH), topImg, topImg.Bounds().Min, draw.Src)
	draw.Draw(img, image.Rect(0, topH, topW, topH+bottomH), bottomImg, bottomImg.Bounds().Min, draw.Src)

	joined, err := top.splitAt(img, format, []int{0, topH + bottomH})
	if err != nil {
		return nil, false, err
	}
	return joined[0], true, nil
}

func pageSize(p *Page) (width, height int, ok bool) {
	if p.Contents == nil {
		return 0, 0, false
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(p.Contents.Bytes()))
	if err != nil {
		return 0, 0, false
	}
	return cfg.Width, cfg.Height, true
}

// splitChapterStrips splits a chapter whose images are strips of the same
// width, sent in parts by size, finding the page height once for the whole
// chapter: a part holding few pages is not enough on its own. A page cut
// between two parts is stacked back. ok is false when the images are not
// such strips or no page height fits, so they can be split one by one.
func splitChapterStrips(pages []*Page) (split []*Page, ok bool, err error) {
	if len(pages) < 2 {
		return nil, false, nil
	}
	width, anyStrip := 0, false
	for _, p := range pages {
		w, _, sized := pageSize(p)
		if !sized || (width != 0 && w != width) {
			return nil, false, nil
		}
		if _, countErr := pagesFromURL(p.URL); countErr == nil {
			return nil, false, nil
		}
		width = w
		anyStrip = anyStrip || p.isStrip()
	}
	if !anyStrip {
		return nil, false, nil
	}

	imgs := make([]image.Image, len(pages))
	allPNG := true
	for i, p := range pages {
		img, format, err := decodeImage(p.Contents.Bytes())
		if err != nil {
			return nil, false, err
		}
		imgs[i] = img
		allPNG = allPNG && format == "png"
	}

	// starts[i] is the row of the whole strip where part i begins
	starts := make([]int, len(imgs)+1)
	for i, img := range imgs {
		starts[i+1] = starts[i] + img.Bounds().Dy()
	}

	// parts cut by size still add up to whole pages; a chapter that does
	// not, like strips followed by pages of another size, is split one by
	// one
	r := splitter.DetectParts(imgs)
	if !r.Reliable || r.Offset != 0 || !wholePages(starts[len(imgs)], r.PageHeight) {
		log.Warnf("Chapter strips: no page height fits the %d images as a whole, splitting them one by one", len(pages))
		return nil, false, nil
	}
	log.Infof("Chapter strips: detected page height %dpx, splitting %d images into %d pages", r.PageHeight, len(pages), len(r.Cuts)-1)

	for i := 0; i+1 < len(r.Cuts); i++ {
		top, bottom := r.Cuts[i], r.Cuts[i+1]
		out := image.NewRGBA(image.Rect(0, 0, width, bottom-top))
		for j, img := range imgs {
			from, to := maxInt(top, starts[j]), minInt(bottom, starts[j+1])
			if from >= to {
				continue
			}
			b := img.Bounds()
			draw.Draw(out, image.Rect(0, from-top, width, to-top), img, image.Pt(b.Min.X, b.Min.Y+from-starts[j]), draw.Src)
		}

		var buf bytes.Buffer
		ext := ".jpg"
		if allPNG {
			ext = ".png"
			err = png.Encode(&buf, out)
		} else {
			err = jpeg.Encode(&buf, out, &jpeg.Options{Quality: 95})
		}
		if err != nil {
			return nil, false, err
		}

		first := pages[0]
		split = append(split, &Page{
			Index:     uint16(i + 1),
			URL:       first.URL,
			Chapter:   first.Chapter,
			Contents:  &buf,
			Size:      uint64(buf.Len()),
			Extension: ext,
		})
	}

	return split, true, nil
}

// wholePages tells whether height closes in pages of pageHeight, give or
// take 2px in all: a near height drifts a little on every page, so it only
// closes after many pages by chance.
func wholePages(height, pageHeight int) bool {
	if pageHeight <= 0 {
		return false
	}
	rem := height % pageHeight
	return minInt(rem, pageHeight-rem) <= 2
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
