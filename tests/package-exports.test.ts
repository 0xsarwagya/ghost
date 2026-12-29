import { createRequire } from "node:module";

import { describe, expect, it } from "vitest";

// Self-reference through the package's own exports map, so this loads the
// built dist (the prepare script builds it on install).
const require = createRequire(import.meta.url);

describe("require() of the built package", () => {
  it("loads the browser entry", () => {
    expect(require("@0xsarwagya/ghost").createGhost).toBeTypeOf("function");
  });

  it("loads the server entry", () => {
    expect(require("@0xsarwagya/ghost/server").verifyGhostProof).toBeTypeOf("function");
  });
});
