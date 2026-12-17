package match

import (
	"fmt"
	"testing"
)

func newBenchDomainList() *domainList {
	m := make(map[string]struct{}, 4096)
	for i := range 4096 {
		m[fmt.Sprintf("domain%d.example.com.", i)] = struct{}{}
	}
	m["baidu.com."] = struct{}{}
	m["qq.com."] = struct{}{}
	m["google.com."] = struct{}{}
	return &domainList{m: m}
}

func BenchmarkDomainListInMiss(b *testing.B) {
	d := newBenchDomainList()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if d.in("www.google.org.") {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkDomainListInHit(b *testing.B) {
	d := newBenchDomainList()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !d.in("www.baidu.com.") {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkDomainListInDeepMiss(b *testing.B) {
	d := newBenchDomainList()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if d.in("a.b.c.d.e.example.org.") {
			b.Fatal("unexpected match")
		}
	}
}
