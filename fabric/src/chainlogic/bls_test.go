package chainlogic
import "testing"
func TestBLSVerifyMatchesPython(t *testing.T) {
	const pub = "b068ad1be382009ac2dce123ec62dca8337d6b93b909b3ee52e31cb9e4098d1b56d596bf3c08166c7b46cb3aa85c23381380055ab9f1a87786f2508f3e4ce5caa5abcdae0a80141ee8ccc3626311e0a53be5d873fa964fd85ad56771f2984579"
	cases := []struct {
		id, msg, sig string
	}{
		{"alice", "68656c6c6f",
			"a15577e10952b4c3bd36612e425442f20f69ef657a1d86274bc7b9e27e8fa1bcceaa6c088a92642a378dec2213b15274"},
		{"bob~20270204~90", "7469636b65742d31",
			"929b42e2beeea71e85ee2c2c552e3cce4ec13ee4ba7752b10c7b70058fab3f1e524fbdfc8bbef165bb18f1d2c2c3d8d1"},
	}
	for _, c := range cases {
		ok, err := BLSVerifyHex(pub, c.id, c.msg, c.sig)
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if !ok {
			t.Fatalf("%s: Python verify=True but Go rejected it (hash-to-curve / DST / scalar order divergence)", c.id)
		}
	}
}
func TestBLSVerifyRejects(t *testing.T) {
	const pub = "b068ad1be382009ac2dce123ec62dca8337d6b93b909b3ee52e31cb9e4098d1b56d596bf3c08166c7b46cb3aa85c23381380055ab9f1a87786f2508f3e4ce5caa5abcdae0a80141ee8ccc3626311e0a53be5d873fa964fd85ad56771f2984579"
	const sig = "a15577e10952b4c3bd36612e425442f20f69ef657a1d86274bc7b9e27e8fa1bcceaa6c088a92642a378dec2213b15274"
	for _, c := range []struct{ id, msg, sig string }{
		{"bob", "68656c6c6f", sig},
		{"alice", "68656c6c6f21", sig},
		{"alice", "68656c6c6f", "00" + sig[2:]},
		{"alice", "68656c6c6f", sig[:94]},
	} {
		ok, _ := BLSVerifyHex(pub, c.id, c.msg, c.sig)
		if ok {
			t.Fatalf("should have been rejected but passed: id=%q msg=%q", c.id, c.msg)
		}
	}
}
