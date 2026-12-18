package detect

import (
	"archive/zip"
	"bytes"
	"testing"
)

func jar(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range names {
		fw, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func kinds(fs []Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Kind] = true
	}
	return m
}

func TestClassFileIsNotMachO(t *testing.T) {
	class := []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x41} // Java 21
	fat := []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02}   // two architectures
	if isNative(class) {
		t.Error("class file reported as native")
	}
	if !isNative(fat) {
		t.Error("fat Mach-O not reported as native")
	}
}

func TestJarRules(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  bool
	}{
		{"guava with its own thirdparty package", []string{
			"META-INF/maven/com.google.guava/guava/pom.properties",
			"com/google/common/base/A.class", "com/google/common/base/B.class",
			"com/google/thirdparty/publicsuffix/C.class",
		}, false},
		{"single library", []string{
			"META-INF/maven/com.fasterxml.jackson.core/jackson-databind/pom.properties",
			"com/fasterxml/jackson/databind/A.class",
		}, false},
		{"merged with descriptors kept", []string{
			"META-INF/maven/a/a/pom.properties", "META-INF/maven/b/b/pom.properties", "META-INF/maven/c/c/pom.properties",
			"com/a/x/A.class", "org/b/x/B.class", "net/c/x/C.class",
		}, false},
		{"merged without descriptors", []string{
			"com/a/x/A.class", "org/b/x/B.class", "net/c/x/C.class",
		}, true},
		{"relocated", []string{
			"org/example/app/H.class", "org/example/app/shaded/guava/I.class",
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kinds(Detect(Files{"lib/x.jar": jar(t, tt.files...)}, Options{}))[ShadedJar]
			if got != tt.want {
				t.Errorf("shaded = %v, want %v", got, tt.want)
			}
		})
	}
}
