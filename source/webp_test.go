package source

import (
	"bytes"
	"image"
	"os"
	"path/filepath"
	"testing"
)

// The fixtures are 64x128 lossy WebP images with four bands of 32 rows:
// black, white, mid gray and red.
func TestPage_SplitMergedPageKeepsWebPColors(t *testing.T) {
	bands := [][3]int{{0, 0, 0}, {255, 255, 255}, {128, 128, 128}, {200, 40, 40}}

	for _, name := range []string{"strip.webp", "strip_alpha.webp"} {
		t.Run(name, func(t *testing.T) {
			contents, err := os.ReadFile(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			page := &Page{URL: "https://example.com/merged_1-4.webp", Index: 1, Contents: bytes.NewBuffer(contents)}

			pages, err := page.SplitMergedPage(false)
			if err != nil {
				t.Fatal(err)
			}
			if len(pages) != len(bands) {
				t.Fatalf("got %d pages, want %d", len(pages), len(bands))
			}

			for i, want := range bands {
				img, _, err := image.Decode(bytes.NewReader(pages[i].Contents.Bytes()))
				if err != nil {
					t.Fatal(err)
				}
				r, g, b, _ := img.At(32, 16).RGBA()
				got := [3]int{int(r >> 8), int(g >> 8), int(b >> 8)}
				for c := range want {
					if diff := got[c] - want[c]; diff < -4 || diff > 4 {
						t.Errorf("page %d: got color %v, want %v", i+1, got, want)
						break
					}
				}
			}
		})
	}
}
