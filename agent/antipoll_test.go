package agent

import (
	"testing"
)

func TestPollLoopDetector(t *testing.T) {
	cases := []struct {
		name  string
		steps []struct {
			id      string
			tool    string
			input   string
			output  string
			isError bool
			want    bool
		}
	}{
		{
			name: "three_identical_webfetch_polls_interleaved_with_sleep_triggers",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s1", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`},
				{id: "s2", tool: "Sleep", input: `{"seconds":60}`, output: "slept"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/api/v1/estate"}`, output: `{"records":173}`, want: true},
			},
		},
		{
			name: "bash_curl_get_and_bash_sleep_triggers_on_third_repeat",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s1", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned"},
				{id: "s2", tool: "Bash", input: `{"command":"sleep 30"}`, output: ""},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://a.ctf/status"}`, output: "churned", want: true},
			},
		},
		{
			name: "identical_bash_calls_back_to_back_without_sleep_trigger_on_fifth",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				// Real-world degenerate loop: the model re-issues the same curl once a
				// second against a failing egress proxy (masked exit 0, identical error
				// output) with no sleep at all.
				{id: "1", tool: "Bash", input: `{"command":"curl -sS -m 15 -o /tmp/g1.txt 'https://api.orderly.org/v1/public/info'; echo"}`, output: "STATUS 000\ncurl: (56) CONNECT tunnel failed, response 403\n"},
				{id: "2", tool: "Bash", input: `{"command":"curl -sS -m 15 -o /tmp/g1.txt 'https://api.orderly.org/v1/public/info'; echo"}`, output: "STATUS 000\ncurl: (56) CONNECT tunnel failed, response 403\n"},
				{id: "3", tool: "Bash", input: `{"command":"curl -sS -m 15 -o /tmp/g1.txt 'https://api.orderly.org/v1/public/info'; echo"}`, output: "STATUS 000\ncurl: (56) CONNECT tunnel failed, response 403\n"},
				{id: "4", tool: "Bash", input: `{"command":"curl -sS -m 15 -o /tmp/g1.txt 'https://api.orderly.org/v1/public/info'; echo"}`, output: "STATUS 000\ncurl: (56) CONNECT tunnel failed, response 403\n"},
				{id: "5", tool: "Bash", input: `{"command":"curl -sS -m 15 -o /tmp/g1.txt 'https://api.orderly.org/v1/public/info'; echo"}`, output: "STATUS 000\ncurl: (56) CONNECT tunnel failed, response 403\n", want: true},
			},
		},
		{
			name: "identical_calls_under_threshold_without_sleep_do_not_trigger",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				// A legitimate short repeat (e.g. re-running a command after an edit)
				// must stay well under the no-sleep threshold.
				{id: "1", tool: "Bash", input: `{"command":"cat /app/src/x.txt"}`, output: "content"},
				{id: "2", tool: "Bash", input: `{"command":"cat /app/src/x.txt"}`, output: "content"},
				{id: "3", tool: "Bash", input: `{"command":"cat /app/src/x.txt"}`, output: "content", want: false},
			},
		},
		{
			name: "changed_response_body_resets_streak",
			steps: []struct {
				id, tool, input, output string
				isError, want           bool
			}{
				{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v1"},
				{id: "s1", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2"},
				{id: "s2", tool: "Sleep", input: `{"seconds":10}`, output: "ok"},
				{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "v2", want: false},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newPollLoopDetector()
			for _, st := range tc.steps {
				d.onToolUse(st.id, st.tool, st.input)
				got := d.onToolResult(st.id, st.output, st.isError)
				if got != st.want {
					t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
				}
			}
		})
	}
}

func TestPollLoopDetectorInterleavedAndProbes(t *testing.T) {
	run := func(t *testing.T, steps []struct {
		id, tool, input, output string
		want                    bool
	}) {
		t.Helper()
		d := newPollLoopDetector()
		for _, st := range steps {
			d.onToolUse(st.id, st.tool, st.input)
			got := d.onToolResult(st.id, st.output, false)
			if got != st.want {
				t.Fatalf("step %s (%s): got triggered=%v, want %v", st.id, st.tool, got, st.want)
			}
		}
	}

	t.Run("repeats_interleaved_with_memory_search_still_trigger", func(t *testing.T) {
		run(t, []struct {
			id, tool, input, output string
			want                    bool
		}{
			{id: "1", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "same"},
			{id: "m1", tool: "memory_search", input: `{"query":"status"}`, output: "hits"},
			{id: "2", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "same"},
			{id: "l1", tool: "list_facts", input: `{}`, output: "facts"},
			{id: "3", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "same"},
			{id: "4", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "same"},
			{id: "5", tool: "WebFetch", input: `{"url":"https://a.ctf/status"}`, output: "same", want: true},
		})
	})

	t.Run("repeats_interleaved_with_different_probe_accumulate_per_signature", func(t *testing.T) {
		run(t, []struct {
			id, tool, input, output string
			want                    bool
		}{
			{id: "a1", tool: "dir_probe", input: `{"base_url":"https://a.ctf"}`, output: "none"},
			{id: "b1", tool: "tcp_probe", input: `{"host":"a.ctf","port":443}`, output: "open"},
			{id: "a2", tool: "dir_probe", input: `{"base_url":"https://a.ctf"}`, output: "none"},
			{id: "b2", tool: "tcp_probe", input: `{"host":"a.ctf","port":443}`, output: "open"},
			{id: "a3", tool: "dir_probe", input: `{"base_url":"https://a.ctf"}`, output: "none"},
			{id: "b3", tool: "tcp_probe", input: `{"host":"a.ctf","port":443}`, output: "open"},
			{id: "a4", tool: "dir_probe", input: `{"base_url":"https://a.ctf"}`, output: "none"},
			{id: "a5", tool: "dir_probe", input: `{"base_url":"https://a.ctf"}`, output: "none", want: true},
		})
	})

	t.Run("http_request_get_repeats_trigger_post_resets", func(t *testing.T) {
		d := newPollLoopDetector()
		get := `{"url":"https://a.ctf/x","method":"GET"}`
		for i, id := range []string{"1", "2", "3", "4"} {
			d.onToolUse(id, "http_request", get)
			if d.onToolResult(id, "ok", false) {
				t.Fatalf("GET repeat %d triggered early", i+1)
			}
		}
		d.onToolUse("p", "http_request", `{"url":"https://a.ctf/x","method":"POST"}`)
		if d.onToolResult("p", "created", false) {
			t.Fatal("POST must reset, not trigger")
		}
		for i, id := range []string{"5", "6", "7", "8"} {
			d.onToolUse(id, "http_request", get)
			if d.onToolResult(id, "ok", false) {
				t.Fatalf("GET after POST repeat %d triggered early", i+1)
			}
		}
		d.onToolUse("9", "http_request", get)
		if !d.onToolResult("9", "ok", false) {
			t.Fatal("fifth identical GET after POST reset should trigger")
		}
	})

	t.Run("write_resets_streak", func(t *testing.T) {
		d := newPollLoopDetector()
		in := `{"url":"https://a.ctf/status"}`
		for _, id := range []string{"1", "2", "3", "4"} {
			d.onToolUse(id, "WebFetch", in)
			if d.onToolResult(id, "same", false) {
				t.Fatal("under threshold")
			}
		}
		d.onToolUse("w", "record_fact", `{"summary":"done"}`)
		_ = d.onToolResult("w", "ok", false)
		d.onToolUse("5", "WebFetch", in)
		if d.onToolResult("5", "same", false) {
			t.Fatal("write must reset the streak")
		}
	})

	t.Run("json_key_order_and_whitespace_do_not_evade", func(t *testing.T) {
		d := newPollLoopDetector()
		inputs := []string{
			`{"url":"https://a.ctf","method":"GET"}`,
			`{ "method": "GET", "url": "https://a.ctf" }`,
			`{"method":"GET","url":"https://a.ctf"}`,
			`{"url":"https://a.ctf", "method":"GET"}`,
			`{ "url" : "https://a.ctf" , "method" : "GET" }`,
		}
		for i, in := range inputs {
			id := string(rune('a' + i))
			d.onToolUse(id, "http_request", in)
			got := d.onToolResult(id, "same", false)
			if i < 4 && got {
				t.Fatalf("repeat %d triggered early", i+1)
			}
			if i == 4 && !got {
				t.Fatal("canonical JSON repeats should trigger on fifth")
			}
		}
	})
}
