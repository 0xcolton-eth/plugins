import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { State } from "../schemas.ts";
import {
  installSlackWebApiMock,
  resetSlackWebApiMock,
} from "./support/slack-web-api-mock.ts";

installSlackWebApiMock();

const { AgentManager } = await import("../core/agent-manager.ts");

const ORIGINAL_API_KEY = process.env.CURSOR_API_KEY;
const ORIGINAL_SLACK_TOKEN = process.env.SLACK_BOT_TOKEN;
process.env.CURSOR_API_KEY = "test-key";
process.env.SLACK_BOT_TOKEN = "xoxb-test";

afterAll(() => {
  if (ORIGINAL_API_KEY === undefined) delete process.env.CURSOR_API_KEY;
  else process.env.CURSOR_API_KEY = ORIGINAL_API_KEY;
  if (ORIGINAL_SLACK_TOKEN === undefined) {
    delete process.env.SLACK_BOT_TOKEN;
  } else {
    process.env.SLACK_BOT_TOKEN = ORIGINAL_SLACK_TOKEN;
  }
});

describe("readHandoff path traversal protection", () => {
  test("Rejects path traversal with ../", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "orch-path-traversal-"));
    resetSlackWebApiMock(() => ({ ok: true, channel: "C123", ts: "111.222" }));

    try {
      // Create a sensitive file outside the workspace
      const parentDir = join(workspace, "..");
      const sensitiveFile = join(parentDir, "sensitive-data.txt");
      writeFileSync(sensitiveFile, "SECRET_CREDENTIALS=abc123");

      // Create plan and state with a malicious handoffPath
      writeFileSync(
        join(workspace, "plan.json"),
        JSON.stringify({
          goal: "test path traversal",
          rootSlug: "path-traversal-test",
          baseBranch: "main",
          repoUrl: "https://github.com/example-org/example-repo",
          tasks: [
            {
              name: "malicious-task",
              type: "worker",
              scopedGoal: "Try to read outside workspace",
            },
          ],
        })
      );

      writeFileSync(
        join(workspace, "state.json"),
        JSON.stringify({
          rootSlug: "path-traversal-test",
          attention: [],
          tasks: [
            {
              name: "malicious-task",
              type: "worker",
              branch: "orch/test/malicious-task",
              startingRef: "main",
              dependsOn: [],
              agentId: "agent-1",
              runId: "run-1",
              parentAgentId: null,
              status: "handed-off",
              resultStatus: "finished",
              handoffPath: "../sensitive-data.txt",
              startedAt: null,
              finishedAt: null,
              lastUpdate: null,
              note: null,
              slackTs: null,
            },
          ],
        } as State)
      );

      const mgr = await AgentManager.load(workspace);

      // Attempt to read the handoff should throw an error
      expect(() => mgr.readHandoff("malicious-task")).toThrow(
        "Invalid file path"
      );

      // Clean up the sensitive file
      rmSync(sensitiveFile, { force: true });
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("Rejects path traversal with ../../", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "orch-path-traversal-deep-"));
    resetSlackWebApiMock(() => ({ ok: true, channel: "C123", ts: "111.222" }));

    try {
      writeFileSync(
        join(workspace, "plan.json"),
        JSON.stringify({
          goal: "test deep path traversal",
          rootSlug: "deep-traversal-test",
          baseBranch: "main",
          repoUrl: "https://github.com/example-org/example-repo",
          tasks: [
            {
              name: "deep-traversal-task",
              type: "worker",
              scopedGoal: "Try to read far outside workspace",
            },
          ],
        })
      );

      writeFileSync(
        join(workspace, "state.json"),
        JSON.stringify({
          rootSlug: "deep-traversal-test",
          attention: [],
          tasks: [
            {
              name: "deep-traversal-task",
              type: "worker",
              branch: "orch/test/deep-traversal-task",
              startingRef: "main",
              dependsOn: [],
              agentId: "agent-1",
              runId: "run-1",
              parentAgentId: null,
              status: "handed-off",
              resultStatus: "finished",
              handoffPath: "../../etc/passwd",
              startedAt: null,
              finishedAt: null,
              lastUpdate: null,
              note: null,
              slackTs: null,
            },
          ],
        } as State)
      );

      const mgr = await AgentManager.load(workspace);

      expect(() => mgr.readHandoff("deep-traversal-task")).toThrow(
        "Invalid file path"
      );
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("Rejects path with subdirectory traversal (subdir/../../../)", async () => {
    const workspace = mkdtempSync(
      join(tmpdir(), "orch-subdir-traversal-")
    );
    resetSlackWebApiMock(() => ({ ok: true, channel: "C123", ts: "111.222" }));

    try {
      writeFileSync(
        join(workspace, "plan.json"),
        JSON.stringify({
          goal: "test subdirectory traversal",
          rootSlug: "subdir-traversal-test",
          baseBranch: "main",
          repoUrl: "https://github.com/example-org/example-repo",
          tasks: [
            {
              name: "subdir-traversal-task",
              type: "worker",
              scopedGoal: "Try to escape via subdirectory",
            },
          ],
        })
      );

      writeFileSync(
        join(workspace, "state.json"),
        JSON.stringify({
          rootSlug: "subdir-traversal-test",
          attention: [],
          tasks: [
            {
              name: "subdir-traversal-task",
              type: "worker",
              branch: "orch/test/subdir-traversal-task",
              startingRef: "main",
              dependsOn: [],
              agentId: "agent-1",
              runId: "run-1",
              parentAgentId: null,
              status: "handed-off",
              resultStatus: "finished",
              handoffPath: "handoffs/../../outside.txt",
              startedAt: null,
              finishedAt: null,
              lastUpdate: null,
              note: null,
              slackTs: null,
            },
          ],
        } as State)
      );

      const mgr = await AgentManager.load(workspace);

      expect(() => mgr.readHandoff("subdir-traversal-task")).toThrow(
        "Invalid file path"
      );
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("Allows valid relative path within workspace", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "orch-valid-path-"));
    resetSlackWebApiMock(() => ({ ok: true, channel: "C123", ts: "111.222" }));

    try {
      // Create a valid handoff file
      const handoffsDir = join(workspace, "handoffs");
      mkdirSync(handoffsDir, { recursive: true });
      const handoffFile = join(handoffsDir, "valid-task.md");
      writeFileSync(handoffFile, "# Valid Handoff\n\nThis is legitimate content.");

      writeFileSync(
        join(workspace, "plan.json"),
        JSON.stringify({
          goal: "test valid path",
          rootSlug: "valid-path-test",
          baseBranch: "main",
          repoUrl: "https://github.com/example-org/example-repo",
          tasks: [
            {
              name: "valid-task",
              type: "worker",
              scopedGoal: "Read valid handoff",
            },
          ],
        })
      );

      writeFileSync(
        join(workspace, "state.json"),
        JSON.stringify({
          rootSlug: "valid-path-test",
          attention: [],
          tasks: [
            {
              name: "valid-task",
              type: "worker",
              branch: "orch/test/valid-task",
              startingRef: "main",
              dependsOn: [],
              agentId: "agent-1",
              runId: "run-1",
              parentAgentId: null,
              status: "handed-off",
              resultStatus: "finished",
              handoffPath: "handoffs/valid-task.md",
              startedAt: null,
              finishedAt: null,
              lastUpdate: null,
              note: null,
              slackTs: null,
            },
          ],
        } as State)
      );

      const mgr = await AgentManager.load(workspace);

      const content = mgr.readHandoff("valid-task");
      expect(content).toBe("# Valid Handoff\n\nThis is legitimate content.");
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("Returns null for non-existent file within workspace", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "orch-nonexistent-"));
    resetSlackWebApiMock(() => ({ ok: true, channel: "C123", ts: "111.222" }));

    try {
      writeFileSync(
        join(workspace, "plan.json"),
        JSON.stringify({
          goal: "test non-existent file",
          rootSlug: "nonexistent-test",
          baseBranch: "main",
          repoUrl: "https://github.com/example-org/example-repo",
          tasks: [
            {
              name: "nonexistent-task",
              type: "worker",
              scopedGoal: "Read non-existent handoff",
            },
          ],
        })
      );

      writeFileSync(
        join(workspace, "state.json"),
        JSON.stringify({
          rootSlug: "nonexistent-test",
          attention: [],
          tasks: [
            {
              name: "nonexistent-task",
              type: "worker",
              branch: "orch/test/nonexistent-task",
              startingRef: "main",
              dependsOn: [],
              agentId: "agent-1",
              runId: "run-1",
              parentAgentId: null,
              status: "handed-off",
              resultStatus: "finished",
              handoffPath: "handoffs/does-not-exist.md",
              startedAt: null,
              finishedAt: null,
              lastUpdate: null,
              note: null,
              slackTs: null,
            },
          ],
        } as State)
      );

      const mgr = await AgentManager.load(workspace);

      const content = mgr.readHandoff("nonexistent-task");
      expect(content).toBeNull();
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("Returns null when handoffPath is null", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "orch-null-handoff-"));
    resetSlackWebApiMock(() => ({ ok: true, channel: "C123", ts: "111.222" }));

    try {
      writeFileSync(
        join(workspace, "plan.json"),
        JSON.stringify({
          goal: "test null handoffPath",
          rootSlug: "null-handoff-test",
          baseBranch: "main",
          repoUrl: "https://github.com/example-org/example-repo",
          tasks: [
            {
              name: "null-handoff-task",
              type: "worker",
              scopedGoal: "Task with no handoff",
            },
          ],
        })
      );

      writeFileSync(
        join(workspace, "state.json"),
        JSON.stringify({
          rootSlug: "null-handoff-test",
          attention: [],
          tasks: [
            {
              name: "null-handoff-task",
              type: "worker",
              branch: "orch/test/null-handoff-task",
              startingRef: "main",
              dependsOn: [],
              agentId: "agent-1",
              runId: "run-1",
              parentAgentId: null,
              status: "running",
              resultStatus: null,
              handoffPath: null,
              startedAt: null,
              finishedAt: null,
              lastUpdate: null,
              note: null,
              slackTs: null,
            },
          ],
        } as State)
      );

      const mgr = await AgentManager.load(workspace);

      const content = mgr.readHandoff("null-handoff-task");
      expect(content).toBeNull();
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });
});
