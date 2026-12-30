import { assembleMessageBody, assembleMessageDetail, mergeMessageRuns } from "./transcript-message.ts";
import assert from "node:assert/strict";
import test from "node:test";

const labels = { thinking: "Thinking", other: (k) => (k === "result" ? "Summary" : "Note") };
const delta = (summary) => ({ kind: "thinking", summary, metadata: { thinking_delta: true } });
const legacy = (summary) => ({ kind: "thinking", summary });

test("lossless thinking deltas concatenate without run-on seam", () => {
  const steps = [delta("The "), delta("quick fox.")];
  assert.equal(assembleMessageBody(steps), "The quick fox.");
});

test("legacy thinking chunks read as one paragraph", () => {
  const steps = [legacy("First idea."), legacy("Second idea.")];
  assert.equal(assembleMessageBody(steps), "First idea. Second idea.");
});

test("lossless chunks after legacy history keep their own verbatim seams", () => {
  const steps = [legacy("Earlier."), delta("hel"), delta("lo.")];
  assert.equal(assembleMessageBody(steps), "Earlier. hello.");
  assert.equal(
    assembleMessageDetail(
      steps.map((step) => ({ ...step, text: step.summary })),
      labels,
    ),
    "[Thinking]\nEarlier. hello.",
  );
});

test("lossless preserves deliberate internal whitespace including whitespace-only chunk", () => {
  const steps = [delta("line one\n"), delta(" "), delta("line two")];
  assert.equal(assembleMessageBody(steps), "line one\n line two");
});

test("empty thinking fragments are skipped without breaking the run", () => {
  const steps = [delta(""), delta("hello"), { kind: "thinking" }, delta(" world")];
  assert.equal(assembleMessageBody(steps), "hello world");
});

test("kind boundary keeps thinking separate from speak lines", () => {
  const steps = [delta("alpha"), delta("beta"), { kind: "text", summary: "visible answer" }, delta("gamma")];
  assert.equal(assembleMessageBody(steps), "alphabeta\nvisible answer\ngamma");
});

test("expanded detail uses one Thinking label per contiguous run", () => {
  const steps = [
    { kind: "thinking", text: "part A", metadata: { thinking_delta: true } },
    { kind: "thinking", text: "part B", metadata: { thinking_delta: true } },
    { kind: "text", text: "answer" },
    { kind: "thinking", text: "part C", metadata: { thinking_delta: true } },
  ];
  const detail = assembleMessageDetail(steps, labels);
  assert.equal(detail, "[Thinking]\npart Apart B\n\n[Note]\nanswer\n\n[Thinking]\npart C");
});

test("mergeMessageRuns folds streamed thinking into one block per contiguous run", () => {
  const steps = [
    { kind: "thinking", text: "part A", metadata: { thinking_delta: true } },
    { kind: "thinking", text: "part B", metadata: { thinking_delta: true } },
    { kind: "text", text: "answer one" },
    { kind: "thinking", text: "part C", metadata: { thinking_delta: true } },
  ];
  assert.deepEqual(mergeMessageRuns(steps), [
    { thinking: true, text: "part Apart B" },
    { thinking: false, text: "answer one" },
    { thinking: true, text: "part C" },
  ]);
});

test("mergeMessageRuns joins text fragments and trims code-block edges", () => {
  assert.deepEqual(
    mergeMessageRuns([
      { kind: "text", text: "  indented edges stay safe" },
      { kind: "result", text: "\nnext paragraph\n" },
    ]),
    [{ thinking: false, text: "indented edges stay safe\n\nnext paragraph" }],
  );
});

test("mergeMessageRuns keeps thinking verbatim and skips empty chunks", () => {
  assert.deepEqual(
    mergeMessageRuns([
      { kind: "thinking", text: "keep ", metadata: { thinking_delta: true } },
      { kind: "thinking", text: " raw", metadata: { thinking_delta: true } },
      { kind: "text", text: "  " },
    ]),
    [{ thinking: true, text: "keep  raw" }],
  );
});
