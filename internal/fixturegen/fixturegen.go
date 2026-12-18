// Package fixturegen builds test archives deterministically from a
// declarative description. Output is byte-identical on every run with the
// same Go version: fixed timestamps, entries in the order given, fixed
// compression settings. It can also build archives that are malformed on
// purpose, which is why it is test-only and never used to read anything.
package fixturegen

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"hash/crc32"
	"io/fs"
	"time"
)

// Epoch is the timestamp written on every entry.
var Epoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// Entry describes one archive entry.
type Entry struct {
	Name string
	Body []byte
	// Mode is the entry's file mode. Zero means a regular 0644 file. For a
	// symlink, Body is the link target.
	Mode fs.FileMode
	// Method is the ZIP compression method; zero means Deflate. Ignored for
	// tar.
	Method uint16
	// Flags are raw ZIP general-purpose flags, for example 0x1 to mark the
	// entry encrypted.
	Flags uint16
	// Raw, when set, writes Body as already-compressed data with these
	// declared sizes, which need not be true.
	Raw *RawHeader
}

// RawHeader holds declared sizes for a raw entry.
type RawHeader struct {
	CRC32              uint32
	CompressedSize     uint64
	UncompressedSize   uint64
	UseRealCompression bool // compress Body with Method but keep the declared sizes
}

// File is a regular file entry.
func File(name, body string) Entry { return Entry{Name: name, Body: []byte(body)} }

// Dir is a directory entry; name should end in "/".
func Dir(name string) Entry { return Entry{Name: name, Mode: fs.ModeDir | 0o755} }

// Symlink is a symbolic link entry.
func Symlink(name, target string) Entry {
	return Entry{Name: name, Body: []byte(target), Mode: fs.ModeSymlink | 0o777}
}

// ZIP builds a ZIP archive.
func ZIP(entries ...Entry) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		method := e.Method
		if method == 0 {
			method = zip.Deflate
		}
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		h := &zip.FileHeader{Name: e.Name, Method: method, Modified: Epoch}
		h.SetMode(mode)
		h.Flags |= e.Flags
		if e.Raw != nil {
			body := e.Body
			if e.Raw.UseRealCompression {
				body = deflate(e.Body)
			}
			h.CRC32 = e.Raw.CRC32
			h.CompressedSize64 = e.Raw.CompressedSize
			if h.CompressedSize64 == 0 {
				h.CompressedSize64 = uint64(len(body))
			}
			h.UncompressedSize64 = e.Raw.UncompressedSize
			fw, err := w.CreateRaw(h)
			must(err)
			_, err = fw.Write(body)
			must(err)
			continue
		}
		fw, err := w.CreateHeader(h)
		must(err)
		_, err = fw.Write(e.Body)
		must(err)
	}
	must(w.Close())
	return buf.Bytes()
}

// Tar builds a tar archive, gzipped when gz is true.
func Tar(gz bool, entries ...Entry) []byte {
	var buf bytes.Buffer
	var tw *tar.Writer
	var zw *gzip.Writer
	if gz {
		zw, _ = gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.ModTime = Epoch
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for _, e := range entries {
		h := &tar.Header{Name: e.Name, ModTime: Epoch, Mode: 0o644, Format: tar.FormatPAX}
		switch {
		case e.Mode&fs.ModeSymlink != 0:
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, string(e.Body), 0o777
		case e.Mode&fs.ModeDir != 0:
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.Body))
		}
		must(tw.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write(e.Body)
			must(err)
		}
	}
	must(tw.Close())
	if zw != nil {
		must(zw.Close())
	}
	return buf.Bytes()
}

// OverlappingZIP builds a ZIP whose central directory lists every name in
// names, all pointing at the same stored local entry. Tools that trust the
// central directory read the same bytes once per name.
func OverlappingZIP(body []byte, names ...string) []byte {
	var buf bytes.Buffer
	le := binary.LittleEndian
	crc := crc32.ChecksumIEEE(body)
	first := names[0]
	// Local file header.
	must(binary.Write(&buf, le, uint32(0x04034b50)))
	must(binary.Write(&buf, le, []uint16{20, 0, 0, 0, 0x2821})) // version, flags, method=store, time, date (1 Jan 2000)
	must(binary.Write(&buf, le, []uint32{crc, uint32(len(body)), uint32(len(body))}))
	must(binary.Write(&buf, le, []uint16{uint16(len(first)), 0}))
	buf.WriteString(first)
	buf.Write(body)
	cdStart := buf.Len()
	for _, n := range names {
		must(binary.Write(&buf, le, uint32(0x02014b50)))
		must(binary.Write(&buf, le, []uint16{20, 20, 0, 0, 0, 0x2821}))
		must(binary.Write(&buf, le, []uint32{crc, uint32(len(body)), uint32(len(body))}))
		must(binary.Write(&buf, le, []uint16{uint16(len(n)), 0, 0, 0, 0}))
		must(binary.Write(&buf, le, []uint32{0, 0})) // external attributes, local header offset
		buf.WriteString(n)
	}
	cdSize := buf.Len() - cdStart
	must(binary.Write(&buf, le, uint32(0x06054b50)))
	must(binary.Write(&buf, le, []uint16{0, 0, uint16(len(names)), uint16(len(names))}))
	must(binary.Write(&buf, le, []uint32{uint32(cdSize), uint32(cdStart)}))
	must(binary.Write(&buf, le, uint16(0)))
	return buf.Bytes()
}

func deflate(b []byte) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	fw, err := w.CreateHeader(&zip.FileHeader{Name: "x", Method: zip.Deflate, Modified: Epoch})
	must(err)
	_, err = fw.Write(b)
	must(err)
	must(w.Close())
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	must(err)
	rc, err := zr.File[0].OpenRaw()
	must(err)
	out := new(bytes.Buffer)
	_, err = out.ReadFrom(rc)
	must(err)
	return out.Bytes()
}

// must panics on errors that cannot happen when writing to memory.
func must(err error) {
	if err != nil {
		panic(err)
	}
}

// ELFWithPackageNote returns a minimal x86-64 ELF shared object whose
// .note.package section holds payload, the JSON package metadata that
// distributions such as Fedora and Amazon Linux 2023 embed in their
// libraries (https://systemd.io/ELF_PACKAGE_METADATA/).
func ELFWithPackageNote(payload string) []byte {
	const ehsize, shentsize = 64, 64
	strtab := "\x00.shstrtab\x00.note.package\x00"
	strOff := ehsize
	noteOff := strOff + len(strtab)
	shOff := noteOff + len(payload)
	shOff += (8 - shOff%8) % 8
	b := make([]byte, shOff+3*shentsize)
	copy(b, "\x7fELF\x02\x01\x01") // 64-bit, little-endian, version 1
	le := binary.LittleEndian
	le.PutUint16(b[16:], 3)    // e_type: ET_DYN
	le.PutUint16(b[18:], 0x3e) // e_machine: x86-64
	le.PutUint32(b[20:], 1)    // e_version
	le.PutUint64(b[40:], uint64(shOff))
	le.PutUint16(b[52:], ehsize)
	le.PutUint16(b[58:], shentsize)
	le.PutUint16(b[60:], 3) // e_shnum
	le.PutUint16(b[62:], 1) // e_shstrndx
	copy(b[strOff:], strtab)
	copy(b[noteOff:], payload)
	section := func(i int, name, typ uint32, off, size int) {
		sh := b[shOff+i*shentsize:]
		le.PutUint32(sh[0:], name)
		le.PutUint32(sh[4:], typ)
		le.PutUint64(sh[24:], uint64(off))
		le.PutUint64(sh[32:], uint64(size))
		le.PutUint64(sh[48:], 1) // sh_addralign
	}
	section(1, 1, 3, strOff, len(strtab))    // .shstrtab, SHT_STRTAB
	section(2, 11, 7, noteOff, len(payload)) // .note.package, SHT_NOTE
	return b
}

// WindowsPE returns a minimal native Windows executable: a DOS stub, a PE
// signature, a COFF header for x86-64 with no sections, and an empty PE32+
// optional header. It carries no .NET (CLR) header and no version resource.
func WindowsPE() []byte {
	b := make([]byte, 0x40+4+20+0xF0)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40) // e_lfanew
	copy(b[0x40:], "PE\x00\x00")
	coff := b[0x44:]
	binary.LittleEndian.PutUint16(coff[0:], 0x8664) // Machine: AMD64
	binary.LittleEndian.PutUint16(coff[16:], 0xF0)  // SizeOfOptionalHeader
	binary.LittleEndian.PutUint16(coff[18:], 0x22)  // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
	opt := coff[20:]
	binary.LittleEndian.PutUint16(opt[0:], 0x20b) // PE32+
	binary.LittleEndian.PutUint32(opt[108:], 16)  // NumberOfRvaAndSizes
	return b
}
