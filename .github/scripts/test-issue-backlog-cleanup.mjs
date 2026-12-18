import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const workflow = readFileSync(
  new URL("../workflows/issue-backlog-cleanup.md", import.meta.url),
  "utf8",
);
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

function readScript(indent) {
  const prefix = " ".repeat(indent);
  const match = workflow.match(
    new RegExp(`^${prefix}script: \\|\\n((?:${prefix}  .*\\n|\\n)+)`, "m"),
  );
  assert.ok(match, `Missing script at indentation ${indent}`);
  return match[1].replace(new RegExp(`^${prefix}  `, "gm"), "");
}

const scanWindow = new AsyncFunction("github", "context", "core", readScript(10));
const timeline = new AsyncFunction(
  "inputs",
  "fetch",
  "process",
  `const {issue_number, page} = inputs;\n${readScript(4)}`,
);

function readCacheSaveJob() {
  const lock = readFileSync(
    new URL("../workflows/issue-backlog-cleanup.lock.yml", import.meta.url),
    "utf8",
  );
  // Match gh-aw's generated job and step blocks without relying on their names.
  const jobs = lock.split(/^jobs:\n/m)[1].split(/(?=^  [\w-]+:\s*$)/m);
  const saves = jobs.flatMap((job) =>
    job.split(/(?=^      - )/m)
      .filter((step) =>
        /^        uses: actions\/cache\/save@/m.test(step) &&
        /^          path: \/tmp\/gh-aw\/cache-memory$/m.test(step))
      .map((step) => ({
        name: job.match(/^    name: (.+)$/m)?.[1] ??
          job.match(/^  ([\w-]+):$/m)?.[1],
        conclusion: "success",
        steps: [{
          name: step.match(/^      - name: (.+)$/m)?.[1],
          conclusion: "success",
        }],
      })),
  );
  assert.equal(saves.length, 1, "Expected one cache-memory save in the workflow lock");
  assert.ok(saves[0].name && saves[0].steps[0].name, "Missing cache-save job or step name");
  return saves[0];
}

const savedCache = readCacheSaveJob();

function run(id, created_at, overrides = {}) {
  return {
    id,
    created_at,
    event: "schedule",
    head_branch: "main",
    conclusion: "success",
    ...overrides,
  };
}

async function findWindow(pages, jobs = {}) {
  const outputs = {};
  const checkedRuns = [];
  const github = {
    rest: { actions: { listWorkflowRuns: Symbol("listWorkflowRuns") } },
    paginate: Object.assign(
      async (_, { run_id }) => {
        checkedRuns.push(run_id);
        return jobs[run_id] || [];
      },
      {
        iterator: async function* (endpoint, { status, branch }) {
          assert.equal(endpoint, github.rest.actions.listWorkflowRuns);
          assert.equal(status, undefined, "Replay must include failed runs");
          assert.equal(branch, undefined, "Branch filtering would cap the results");
          for (const data of pages) yield { data };
        },
      },
    ),
  };
  github.rest.actions.getWorkflowRun = async () => ({
    data: { created_at: "2026-10-22T05:00:00Z", workflow_id: 1 },
  });
  await scanWindow(
    github,
    {
      repo: { owner: "canonical", repo: "authd" },
      runId: 100,
      payload: { repository: { default_branch: "main" } },
    },
    {
      setOutput: (key, value) => {
        outputs[key] = value;
      },
      info: () => {},
    },
  );
  return { outputs, checkedRuns };
}

test("empty normalized pages use the first-run window", async () => {
  const { outputs } = await findWindow([[]]);
  assert.equal(outputs.since, "2026-10-21T05:00:00.000Z");
  assert.equal(outputs.until, "2026-10-22T05:00:00.000Z");
});

test("pagination skips ineligible runs and agents that did not succeed", async () => {
  const { outputs, checkedRuns } = await findWindow(
    [
      [
        run(100, "2026-10-20T05:00:00Z"),
        run(99, "2026-10-23T05:00:00Z"),
        run(98, "2026-10-21T05:00:00Z", { event: "push" }),
        run(96, "2026-10-20T05:00:00Z"),
        run(97, "2026-10-21T05:00:00Z", { event: "workflow_dispatch" }),
      ],
      [run(95, "2026-10-19T05:00:00Z")],
      [run(94, "2026-10-18T05:00:00Z")],
    ],
    {
      97: [{ name: "agent", conclusion: "skipped" }],
      96: [{ name: "agent", conclusion: "failure" }],
      95: [{ name: "agent", conclusion: "success" }, savedCache],
      94: [{ name: "agent", conclusion: "success" }, savedCache],
    },
  );
  assert.deepEqual(checkedRuns, [97, 96, 95]);
  assert.equal(outputs.since, "2026-10-19T04:00:00.000Z");
});

test("without a checkpoint, replay from before the earliest eligible run", async () => {
  const { outputs, checkedRuns } = await findWindow(
    [
      [run(99, "2026-10-21T05:00:00Z")],
      [
        run(98, "2026-10-18T05:00:00Z", { conclusion: "failure" }),
        run(97, "2026-10-17T05:00:00Z", { head_branch: "feature" }),
        run(96, "2026-10-16T05:00:00Z", { event: "push" }),
      ],
    ],
    { 99: [{ name: "agent", conclusion: "success" }] },
  );
  assert.deepEqual(checkedRuns, [99]);
  assert.equal(outputs.since, "2026-10-17T05:00:00.000Z");
  assert.equal(outputs.until, "2026-10-22T05:00:00.000Z");
});

test("checkpoints require a successful cache-save step", async (t) => {
  const cases = {
    "missing cache job": [],
    "skipped cache job": [{ ...savedCache, conclusion: "skipped" }],
    "failed cache job": [{ ...savedCache, conclusion: "failure" }],
    "missing steps": [{ ...savedCache, steps: undefined }],
    "missing save step": [{ ...savedCache, steps: [] }],
    "other successful step": [{
      ...savedCache,
      steps: [{ name: "Setup Scripts", conclusion: "success" }],
    }],
  };
  for (const conclusion of ["skipped", "failure", "cancelled", null]) {
    cases[`${conclusion} save step`] = [{
      ...savedCache,
      steps: [{ ...savedCache.steps[0], conclusion }],
    }];
  }
  for (const [name, cacheJobs] of Object.entries(cases)) {
    await t.test(name, async () => {
      const { outputs, checkedRuns } = await findWindow(
        [[
          run(99, "2026-10-21T05:00:00Z"),
          run(98, "2026-10-19T05:00:00Z"),
        ]],
        {
          99: [{ name: "agent", conclusion: "success" }, ...cacheJobs],
          98: [{ name: "agent", conclusion: "success" }, savedCache],
        },
      );
      assert.deepEqual(checkedRuns, [99, 98]);
      assert.equal(outputs.since, "2026-10-19T04:00:00.000Z");
    });
  }
});

test("timeline requests stay read-only and repository-scoped across pages", async () => {
  const requests = [];
  const events = [{ event: "marked_as_duplicate" }, { event: "cross-referenced" }];
  const fetch = async (url, options) => {
    requests.push({ url, options });
    return {
      ok: true,
      json: async () => events,
      headers: new Headers(
        requests.length === 1
          ? { link: '<https://api.github.com/repos/canonical/authd/issues/42/timeline?page=2>; rel="next"' }
          : {},
      ),
    };
  };
  const env = { env: { GH_TOKEN: "test-token" } };
  const first = await timeline({ issue_number: 42, page: 1 }, fetch, env);
  assert.deepEqual(first, { events, next_page: 2 });
  const last = await timeline(
    { issue_number: 42, page: first.next_page }, fetch, env,
  );
  assert.deepEqual(last, { events, next_page: null });
  for (const [index, { url, options }] of requests.entries()) {
    assert.equal(
      url,
      `https://api.github.com/repos/canonical/authd/issues/42/timeline?per_page=100&page=${index + 1}`,
    );
    assert.equal(options.method, "GET");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer test-token");
  }
});

test("invalid timeline inputs fail before any request", async () => {
  const fetch = () => assert.fail("Unexpected API request");
  const invalidInputs = [
    undefined, null, 0, -1, 1.5, "1/../../other", Number.MAX_SAFE_INTEGER + 1,
  ];
  for (const invalid of invalidInputs) {
    await assert.rejects(
      timeline({ issue_number: invalid, page: 1 }, fetch, {}),
      /positive safe integers/,
    );
    await assert.rejects(
      timeline({ issue_number: 42, page: invalid }, fetch, {}),
      /positive safe integers/,
    );
  }
});

test("timeline API failures are not returned as empty evidence", async () => {
  const inputs = { issue_number: 42, page: 1 };
  const env = { env: {} };
  await assert.rejects(
    timeline(inputs, async () => ({ ok: false, status: 403 }), env),
    /HTTP 403/,
  );
  await assert.rejects(
    timeline(inputs, async () => ({
      ok: true,
      json: async () => ({ message: "not an event list" }),
    }), env),
    /must be an array/,
  );
  await assert.rejects(
    timeline(inputs, async () => { throw new Error("Network timeout"); }, env),
    /Network timeout/,
  );
});
