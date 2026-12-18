package main
import "testing"
func pyWindow(total int, frm int, lim int) (int, int) {
	if lim <= 0 {
		lim = total
	}
	if frm < 0 {
		frm = total - lim
		if frm < 0 {
			frm = 0
		}
	}
	if frm < 0 {
		frm = 0
	}
	if frm > total {
		frm = total
	}
	n := lim
	if n > total-frm {
		n = total - frm
	}
	if n < 0 {
		n = 0
	}
	return frm, n
}
func TestWindowParity(t *testing.T) {
	froms := []int{-1, 0, 1, 2, 4, 5, 9}
	limits := []int{0, 1, 2, 5, 200}
	for n := 0; n <= 6; n++ {
		for _, f := range froms {
			for _, l := range limits {
				gf, gc := window(n, f, l)
				pf, pc := pyWindow(n, f, l)
				if gf != pf || gc != pc {
					t.Fatalf("n=%d from=%d limit=%d: go=(%d,%d) python=(%d,%d)",
						n, f, l, gf, gc, pf, pc)
				}
			}
		}
	}
}
func TestWindowTailDefault(t *testing.T) {
	if f, n := window(5, -1, 2); f != 3 || n != 2 {
		t.Fatalf("the default should take the tail (3,2), got (%d,%d)", f, n)
	}
	if f, n := window(5, 0, 2); f != 0 || n != 2 {
		t.Fatalf("explicit from=0 should take the head (0,2), got (%d,%d)", f, n)
	}
}
