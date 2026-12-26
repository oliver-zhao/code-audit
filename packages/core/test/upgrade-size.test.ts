import { describe, expect, it } from "vitest";
import { MAX_UPGRADE_VERSION_LENGTH, classifyUpgrade } from "../src/upgradeSize.js";

const size = (installed: string, target: string, ecosystem: string | undefined): string => {
  const result = classifyUpgrade(installed, target, ecosystem);
  // "!": possibly breaking; "~": the installed version is a pre-release.
  return `${result.kind}${result.possiblyBreaking ? "!" : ""}${result.fromPrerelease ? "~" : ""}`;
};

describe("classifyUpgrade: SemVer ecosystems", () => {
  it("reads patch, minor and major from the first number that differs", () => {
    expect(size("1.2.3", "1.2.5", "npm")).toBe("patch");
    expect(size("1.2.3", "1.4.0", "npm")).toBe("minor");
    expect(size("3.2.6", "4.1.12", "npm")).toBe("major!");
    expect(size("1.2.3", "2.0.0", "crates.io")).toBe("major!");
    for (const ecosystem of ["npm", "crates.io", "Packagist", "Pub", "Hex", "NPM", "packagist"]) {
      expect(size("1.2.3", "1.2.4", ecosystem), ecosystem).toBe("patch");
    }
  });

  it("follows the caret convention for 0.x and 0.0.x", () => {
    expect(size("0.7.29", "0.7.30", "npm")).toBe("patch");
    expect(size("0.7.29", "0.8.1", "npm")).toBe("minor!");
    expect(size("0.0.3", "0.0.4", "npm")).toBe("patch!");
    expect(size("0.0.3", "0.1.0", "npm")).toBe("minor!");
    expect(size("0.9.0", "1.0.0", "npm")).toBe("major!");
  });

  it("accepts a leading v and ignores build metadata", () => {
    expect(size("v1.2.3", "1.2.4", "npm")).toBe("patch");
    expect(size("1.2.3+build.5", "V1.3.0+exp.sha.5114f85", "npm")).toBe("minor");
  });

  it("classifies by the numbers when a pre-release is on either side of a clear change", () => {
    expect(size("1.2.3-beta.1", "1.3.0", "npm")).toBe("minor!~");
    expect(size("1.2.3", "2.0.0-rc.1", "npm")).toBe("major!");
    expect(size("1.2.3", "1.2.4-rc.1", "npm")).toBe("patch");
    expect(size("0.0.1-security", "0.0.2", "npm")).toBe("patch!~");
  });

  it("marks an upgrade from an installed pre-release as possibly breaking", () => {
    expect(classifyUpgrade("2.0.0-beta.1", "2.0.1", "npm")).toEqual({
      kind: "patch",
      possiblyBreaking: true,
      fromPrerelease: true,
    });
    expect(classifyUpgrade("2.0.0", "2.0.1", "npm")).toEqual({ kind: "patch", possiblyBreaking: false });
    expect(size("2.0.0-beta.1", "3.0.0", "npm")).toBe("major!~");
    // The same numbers: still unknown.
    expect(size("2.0.0-beta.1", "2.0.0", "npm")).toBe("unknown");
    expect(size("2.0.0rc1", "2.0.1", "PyPI")).toBe("patch!~");
    expect(size("2.0.0.dev3", "2.1", "PyPI")).toBe("minor!~");
    expect(size("2.0.0.post1", "2.0.1", "PyPI")).toBe("patch");
    expect(size("2.0.0-SNAPSHOT", "2.0.1-SNAPSHOT", "Maven")).toBe("patch!~");
    expect(size("2.0.0-rc1", "2.1.0-rc1", "Maven")).toBe("minor!~");
    expect(size("2.0.0-jre", "2.0.1-jre", "Maven")).toBe("patch");
    expect(size("2.0.0-beta1", "2.0.1", "NuGet")).toBe("patch!~");
    expect(size("v2.0.0-rc.1", "v2.0.1", "Go")).toBe("patch!~");
  });

  it("reads only valid SemVer", () => {
    // Leading zeros in a number, empty identifiers: not SemVer.
    for (const bad of ["01.2.3", "1.02.3", "1.2.04", "1.2.4-a..b", "1.2.4-.a", "1.2.4-a.", "1.2.4-01", "1.2.4-rc.01", "1.2.4+a..b", "1.2.4+", "1.2.4-a+"]) {
      expect(size("1.2.3", bad, "npm"), bad).toBe("unknown");
      expect(size(bad, "9.9.9", "npm"), bad).toBe("unknown");
    }
    // Valid, if unusual.
    for (const good of ["1.2.4--", "1.2.4-0", "1.2.4-rc.0", "1.2.4-0a", "1.2.4-a-b.c", "1.2.4+001", "1.2.4-x+01.-", "0.0.0"]) {
      expect(size("1.2.3", good, "npm"), good).toBe(good === "0.0.0" ? "unknown" : "patch");
    }
    expect(size("0.0.0", "0.0.1", "npm")).toBe("patch!");
  });

  it("is unknown when the numbers are equal or the target is not higher", () => {
    expect(size("1.0.0-rc.1", "1.0.0", "npm")).toBe("unknown");
    expect(size("1.0.0", "1.0.0-rc.1", "npm")).toBe("unknown");
    expect(size("1.0.0", "1.0.0", "npm")).toBe("unknown");
    expect(size("1.0.0+a", "1.0.0+b", "npm")).toBe("unknown");
    expect(size("2.0.0", "1.9.9", "npm")).toBe("unknown");
    expect(size("1.3.0", "1.2.9", "npm")).toBe("unknown");
    expect(size("1.2.4", "1.2.3", "npm")).toBe("unknown");
  });

  it("is unknown for anything that is not MAJOR.MINOR.PATCH", () => {
    for (const bad of ["1.2", "1", "1.2.3.4", "", " ", "latest", "^1.2.3", "1.2.x", "1.2.3-", "1.2.3+", "1..3", "1.2.3-be ta", "vv1.2.3", "-1.2.3", "1.2.3-β", "１.2.3"]) {
      expect(size(bad, "9.9.9", "npm"), JSON.stringify(bad)).toBe("unknown");
      expect(size("0.0.1", bad, "npm"), JSON.stringify(bad)).toBe("unknown");
    }
  });
});

describe("classifyUpgrade: Go", () => {
  it("reads v-prefixed versions and OSV fixed versions without the v", () => {
    expect(size("v1.2.3", "1.2.4", "Go")).toBe("patch");
    expect(size("v1.2.3", "v1.3.0", "Go")).toBe("minor");
    expect(size("v0.3.1", "0.4.0", "Go")).toBe("minor!");
    expect(size("v2.0.0+incompatible", "v2.1.0+incompatible", "Go")).toBe("minor");
    expect(size("v1.9.0", "v2.0.0+incompatible", "Go")).toBe("major!");
    expect(size("v1.2.3-rc.1", "v1.2.4", "Go")).toBe("patch!~");
  });

  it("is unknown for every form of pseudo-version, on either side", () => {
    const pseudo = [
      "v0.0.0-20210101000000-abcdefabcdef",
      "v1.2.4-0.20210101000000-abcdefabcdef",
      "v1.2.4-pre.0.20210101000000-abcdefabcdef",
      "v2.0.0-20210101000000-abcdefabcdef+incompatible",
      "0.0.0-20220314234659-1baeb1ce4c0b",
      // Upper-case hex, and a commit prefix that is not 12 digits long.
      "v0.0.0-20200101000000-ABCDEFABCDEF",
      "v1.2.4-20200101000000-abcdefabcde",
      "v1.2.4-0.20200101000000-abcdef1",
      "v1.2.4-rc.1.0.20200101000000-AbCdEf123456789",
    ];
    for (const version of pseudo) {
      expect(size(version, "v9.0.0", "Go"), version).toBe("unknown");
      expect(size("v0.0.0", version, "Go"), version).toBe("unknown");
    }
  });
});

describe("classifyUpgrade: PyPI (PEP 440)", () => {
  it("pads one or two release segments with zeros", () => {
    expect(size("2.19", "2.20.0", "PyPI")).toBe("minor");
    expect(size("2", "2.0.1", "PyPI")).toBe("patch");
    expect(size("1.4", "2", "PyPI")).toBe("major!");
    expect(size("0.1.2", "0.1.5", "PyPI")).toBe("patch");
    expect(size("0.1.2", "0.2", "PyPI")).toBe("minor!");
    expect(size("1.2.3.4", "1.2.3.5", "PyPI")).toBe("patch");
  });

  it("reads pre, post, dev and local versions", () => {
    expect(size("1.2.3rc1", "1.3.0", "PyPI")).toBe("minor!~");
    expect(size("1.2.3.post1", "1.2.4", "PyPI")).toBe("patch");
    expect(size("1.2.3.dev4", "2.0.0a1", "PyPI")).toBe("major!~");
    expect(size("1.2.3+local.1", "1.2.4", "PyPI")).toBe("patch");
    expect(size("V1.2.3", "1.2.4-1", "PyPI")).toBe("patch");
    expect(size("1.0.0_beta_2", "1.1", "PyPI")).toBe("minor!~");
  });

  it("is unknown across epochs, and reads the numbers within one", () => {
    expect(size("1.2.3", "1!1.0.0", "PyPI")).toBe("unknown");
    expect(size("1!1.0.0", "2!1.0.1", "PyPI")).toBe("unknown");
    expect(size("1!1.0.0", "1!1.0.1", "PyPI")).toBe("patch");
    expect(size("0!1.0.0", "1.1.0", "PyPI")).toBe("minor");
  });

  it("is unknown when only pre, post or dev differ, and for non-versions", () => {
    expect(size("1.0.0rc1", "1.0.0", "PyPI")).toBe("unknown");
    expect(size("1.0.0", "1.0.0.post1", "PyPI")).toBe("unknown");
    expect(size("1.0", "1.0.0", "PyPI")).toBe("unknown");
    for (const bad of ["1.0.0junk", "abc", "1.", ".1", "1.0+", "1.0+a b", "x!1.0", "1!!1.0", ">=1.0", "1.0.*"]) {
      expect(size(bad, "9.9.9", "PyPI"), bad).toBe("unknown");
    }
  });
});

describe("classifyUpgrade: Maven", () => {
  it("reads one to four numbers", () => {
    expect(size("2.14.1", "2.17.1", "Maven")).toBe("minor");
    expect(size("2.17", "2.17.1", "Maven")).toBe("patch");
    expect(size("5.3.20", "6.0.0", "Maven")).toBe("major!");
    expect(size("1.2.3.4", "1.2.3.5", "Maven")).toBe("patch");
    expect(size("9", "10", "Maven")).toBe("major!");
  });

  it("treats Final, RELEASE, GA and no qualifier as the same", () => {
    expect(size("5.4.0.Final", "5.4.24.Final", "Maven")).toBe("patch");
    expect(size("5.4.0.Final", "5.6.1", "Maven")).toBe("minor");
    expect(size("2.1.0.RELEASE", "2.1.5-GA", "Maven")).toBe("patch");
    expect(size("1.0.0-final", "2.0.0.ga", "Maven")).toBe("major!");
  });

  it("is unknown when the two sides carry different other qualifiers", () => {
    expect(size("31.1-jre", "32.0.0-android", "Maven")).toBe("unknown");
    expect(size("31.1", "32.0.0-jre", "Maven")).toBe("unknown");
    expect(size("1.0.0-SNAPSHOT", "1.0.1", "Maven")).toBe("unknown");
    expect(size("1.0.0", "1.1.0-rc1", "Maven")).toBe("unknown");
    expect(size("1.0.0.Beta1", "1.0.1.Final", "Maven")).toBe("unknown");
  });

  it("compares the numbers when both sides carry the same qualifier", () => {
    expect(size("31.1-jre", "32.0.0-jre", "Maven")).toBe("major!");
    expect(size("31.0-android", "31.1-ANDROID", "Maven")).toBe("minor");
    expect(size("1.0.0-jre", "1.0.0-jre", "Maven")).toBe("unknown");
  });

  it("is unknown for ranges, properties and other text", () => {
    for (const bad of ["[1.0,2.0)", "${spring.version}", "1.0.0-", "1x", "1.2x", "release", "1.0.0-a b", "1.0.0-<b>"]) {
      expect(size(bad, "9.9.9", "Maven"), bad).toBe("unknown");
    }
  });
});

describe("classifyUpgrade: NuGet and RubyGems", () => {
  it("NuGet: up to four numbers, the fourth is a patch", () => {
    expect(size("4.2.11", "4.2.11.1", "NuGet")).toBe("patch");
    expect(size("12.0.1", "13.0.1", "NuGet")).toBe("major!");
    expect(size("1.0", "1.1.0-beta1", "NuGet")).toBe("minor");
    expect(size("1.0.0.0", "1.0.0", "NuGet")).toBe("unknown");
    expect(size("1.0.0.0.1", "2.0.0", "NuGet")).toBe("unknown");
    expect(size("v1.0.0", "2.0.0", "NuGet")).toBe("unknown");
  });

  it("RubyGems: dotted numbers only", () => {
    expect(size("6.1.4", "6.1.4.1", "RubyGems")).toBe("patch");
    expect(size("6.1.4", "6.2", "RubyGems")).toBe("minor");
    expect(size("6.1.4", "7.0.0", "RubyGems")).toBe("major!");
    expect(size("6.1.4", "7.0.0.rc1", "RubyGems")).toBe("unknown");
    expect(size("6.1.4.pre", "7.0.0", "RubyGems")).toBe("unknown");
    expect(size("6.1.4", "7.0.0-java", "RubyGems")).toBe("unknown");
  });
});

describe("classifyUpgrade: everything else", () => {
  it("is unknown for ecosystems without a parser", () => {
    for (const ecosystem of ["Debian:12", "Alpine:v3.19", "Ubuntu", "Linux", "GitHub Actions", "", "__proto__", "constructor", "toString", undefined]) {
      expect(size("1.2.3", "1.2.4", ecosystem), String(ecosystem)).toBe("unknown");
    }
  });

  it("never marks an unknown size as possibly breaking", () => {
    expect(classifyUpgrade("x", "y", "npm")).toEqual({ kind: "unknown", possiblyBreaking: false });
  });

  it("is unknown for over-long versions and returns at once on hostile input", () => {
    const longest = `1.2.${"9".repeat(MAX_UPGRADE_VERSION_LENGTH - 4)}`;
    expect(longest.length).toBe(MAX_UPGRADE_VERSION_LENGTH);
    // 96 digits are not an exact number: unknown, not a guess.
    expect(size("1.2.3", longest, "npm")).toBe("unknown");
    expect(size("1.2.3", `1.2.4-${"a".repeat(MAX_UPGRADE_VERSION_LENGTH)}`, "npm")).toBe("unknown");
    expect(size("1.2.3", `1.2.4-${"a".repeat(MAX_UPGRADE_VERSION_LENGTH - 6)}`, "npm")).toBe("patch");
    const hostile = [
      "1".repeat(100_000),
      `${"1.".repeat(50_000)}1`,
      `1.0.0-${"a-".repeat(50_000)}`,
      `1.0${"rc".repeat(50_000)}!`,
      `1.0${"-_.".repeat(30)}x`,
      `${"0".repeat(99)}!`,
      "1.2.3\u0000",
      "1.2.3\n1.2.4",
      "1.2.3\u202e",
      "<script>alert(1)</script>",
      "1.2.3|x",
    ];
    const started = Date.now();
    for (const ecosystem of ["npm", "Go", "PyPI", "Maven", "NuGet", "RubyGems"]) {
      for (const version of hostile) {
        expect(size(version, "9.9.9", ecosystem)).toBe("unknown");
        expect(size("0.0.1", version, ecosystem)).toBe("unknown");
      }
    }
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("does not throw on values that are not strings", () => {
    for (const value of [undefined, null, 5, {}, []]) {
      expect(classifyUpgrade(value as unknown as string, "1.0.0", "npm").kind).toBe("unknown");
      expect(classifyUpgrade("1.0.0", value as unknown as string, "npm").kind).toBe("unknown");
    }
  });
});
