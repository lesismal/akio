// The load generator of tools/bench/webdav.sh: one WebDAV operation at a fixed number of
// concurrent clients (each its own keep-alive connection), for a set time after a warm-up.
// It prints one line: requests per second, MB/s of bodies, p50/p99 latency, and the server's
// CPU time per request (from /proc/PID/stat over the measured window, when -pid is given).
//
//	go run ./load -url http://127.0.0.1:8080 -op put -size 4096 -c 16 -d 8s -pid 1234
//
// Operations, each in its own collection under -dir so runs do not see each other's files:
//
//	put       PUT -size bytes, each client over its own file
//	get       GET of one -size file shared by all clients
//	propfind  PROPFIND Depth: 1 (allprop, no body) on a collection of -entries files
//	copy      COPY of one 4 KiB file to a file of each client's own, Overwrite: T
//	move      MOVE of each client's 4 KiB file back and forth between two names
//	lock      LOCK (exclusive write, Depth: 0) then UNLOCK of each client's own file;
//	          both requests count
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	base    = flag.String("url", "http://127.0.0.1:8080", "server")
	op      = flag.String("op", "put", "put, get, propfind, copy, move or lock")
	size    = flag.Int("size", 4096, "body size for put and get")
	clients = flag.Int("c", 1, "concurrent clients")
	dur     = flag.Duration("d", 8*time.Second, "measured time")
	warm    = flag.Duration("warm", 2*time.Second, "warm-up before measuring")
	pid     = flag.Int("pid", 0, "server pid, for CPU time per request")
	dir     = flag.String("dir", "/bench", "collection the run works in (created)")
	entries = flag.Int("entries", 1000, "files in the propfind collection")
	label   = flag.String("label", "", "first column of the output line")
)

var client *http.Client

func do(method, path string, body []byte, hdr map[string]string) (*http.Response, int64, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, *base+path, r)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp, n, err
}

func must(method, path string, body []byte, hdr map[string]string) *http.Response {
	resp, _, err := do(method, path, body, hdr)
	if err != nil {
		log.Fatalf("%s %s: %v", method, path, err)
	}
	if resp.StatusCode >= 300 && !(method == "MKCOL" && resp.StatusCode == 405) {
		log.Fatalf("%s %s: %s", method, path, resp.Status)
	}
	return resp
}

// cpuTicks is the server's user + system time in clock ticks.
func cpuTicks() int64 {
	if *pid == 0 {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", *pid))
	if err != nil {
		log.Fatal(err)
	}
	// Fields after the command name, which is in parentheses and may hold spaces.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+2:]))
	u, _ := strconv.ParseInt(f[11], 10, 64)
	s, _ := strconv.ParseInt(f[12], 10, 64)
	return u + s
}

type result struct {
	lat   []time.Duration
	bytes int64
	errs  int
}

func main() {
	flag.Parse()
	client = &http.Client{Transport: &http.Transport{
		MaxIdleConns:        *clients * 2,
		MaxIdleConnsPerHost: *clients * 2,
		MaxConnsPerHost:     *clients,
		DisableCompression:  true,
	}}
	d := *dir
	must("MKCOL", d+"/", nil, nil)
	payload := bytes.Repeat([]byte("akio-webdav-bench."), *size/18+1)[:*size]
	small := payload
	if len(small) > 4096 || *op != "put" && *op != "get" {
		small = bytes.Repeat([]byte("x"), 4096)
	}

	// Setup, then one function per client that makes one request (or, for lock, two) and
	// reports the bytes moved and whether all went well.
	var step func(c, n int) (int64, int, bool)
	ok := func(r *http.Response, err error) bool { return err == nil && r.StatusCode < 300 }
	switch *op {
	case "put":
		step = func(c, n int) (int64, int, bool) {
			r, _, err := do("PUT", fmt.Sprintf("%s/c%d", d, c), payload, nil)
			return int64(len(payload)), 1, ok(r, err)
		}
	case "get":
		must("PUT", d+"/f", payload, nil)
		step = func(c, n int) (int64, int, bool) {
			r, b, err := do("GET", d+"/f", nil, nil)
			return b, 1, ok(r, err) && b == int64(len(payload))
		}
	case "propfind":
		must("MKCOL", d+"/many/", nil, nil)
		var wg sync.WaitGroup
		for w := 0; w < 16; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := w; i < *entries; i += 16 {
					must("PUT", fmt.Sprintf("%s/many/file-%04d.txt", d, i), small[:100], nil)
				}
			}(w)
		}
		wg.Wait()
		step = func(c, n int) (int64, int, bool) {
			r, b, err := do("PROPFIND", d+"/many/", nil, map[string]string{"Depth": "1"})
			return b, 1, err == nil && r.StatusCode == 207
		}
	case "copy":
		must("PUT", d+"/src", small, nil)
		step = func(c, n int) (int64, int, bool) {
			r, _, err := do("COPY", d+"/src", nil, map[string]string{
				"Destination": *base + fmt.Sprintf("%s/c%d", d, c), "Overwrite": "T"})
			return 0, 1, ok(r, err)
		}
	case "move":
		for c := 0; c < *clients; c++ {
			must("PUT", fmt.Sprintf("%s/c%d-0", d, c), small, nil)
		}
		step = func(c, n int) (int64, int, bool) {
			from, to := fmt.Sprintf("%s/c%d-%d", d, c, n%2), fmt.Sprintf("%s/c%d-%d", d, c, (n+1)%2)
			r, _, err := do("MOVE", from, nil, map[string]string{
				"Destination": *base + to, "Overwrite": "T"})
			return 0, 1, ok(r, err)
		}
	case "lock":
		for c := 0; c < *clients; c++ {
			must("PUT", fmt.Sprintf("%s/c%d", d, c), small, nil)
		}
		lockBody := []byte(`<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>bench</D:owner></D:lockinfo>`)
		step = func(c, n int) (int64, int, bool) {
			p := fmt.Sprintf("%s/c%d", d, c)
			r, _, err := do("LOCK", p, lockBody, map[string]string{
				"Depth": "0", "Timeout": "Second-60", "Content-Type": "application/xml"})
			if !ok(r, err) {
				return 0, 1, false
			}
			tok := r.Header.Get("Lock-Token")
			r, _, err = do("UNLOCK", p, nil, map[string]string{"Lock-Token": tok})
			return 0, 2, ok(r, err) && r.StatusCode == 204
		}
	default:
		log.Fatalf("unknown op %q", *op)
	}

	start := time.Now()
	from, until := start.Add(*warm), start.Add(*warm+*dur)
	var (
		res     = make([]result, *clients)
		wg      sync.WaitGroup
		cpuFrom atomic.Int64
	)
	go func() {
		time.Sleep(time.Until(from))
		cpuFrom.Store(cpuTicks())
	}()
	for c := 0; c < *clients; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			r := &res[c]
			for n := 0; time.Now().Before(until); n++ {
				t0 := time.Now()
				b, reqs, good := step(c, n)
				t1 := time.Now()
				if t1.Before(from) || t1.After(until) {
					continue
				}
				if !good {
					r.errs += reqs
					continue
				}
				per := t1.Sub(t0) / time.Duration(reqs)
				for i := 0; i < reqs; i++ {
					r.lat = append(r.lat, per)
				}
				r.bytes += b
			}
		}(c)
	}
	time.Sleep(time.Until(until))
	cpu := cpuTicks() - cpuFrom.Load()
	wg.Wait()

	var all []time.Duration
	var bytesTotal int64
	errs := 0
	for _, r := range res {
		all = append(all, r.lat...)
		bytesTotal += r.bytes
		errs += r.errs
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	pct := func(p float64) float64 {
		if len(all) == 0 {
			return 0
		}
		return float64(all[int(p*float64(len(all)-1))].Microseconds()) / 1000
	}
	secs := dur.Seconds()
	n := float64(len(all))
	cpuPer := 0.0
	if n > 0 {
		cpuPer = float64(cpu) * 1e6 / 100 / n // clock ticks are 10 ms
	}
	fmt.Printf("%s\top=%s\tsize=%d\tc=%d\treqs=%d\trps=%.0f\tMBps=%.1f\tp50ms=%.3f\tp99ms=%.3f\tcpu_us_req=%.1f\terrs=%d\n",
		*label, *op, *size, *clients, len(all), n/secs, float64(bytesTotal)/secs/1e6,
		pct(0.50), pct(0.99), cpuPer, errs)
}
