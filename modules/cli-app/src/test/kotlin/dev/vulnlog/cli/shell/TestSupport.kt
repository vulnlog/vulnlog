// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import java.io.File
import java.nio.file.Files
import java.nio.file.Path

/**
 * Builds a Vulnlog YAML with reports from multiple reporters, so that suppress would emit more
 * than one file unless filtered.
 */
internal fun vulnlogYamlMultiReporter(): String =
    """
    ---
    schemaVersion: "1"

    project:
      organization: Acme Corp
      name: Acme Web App
      author: Acme Corp Security Team

    releases:
      - id: 1.0.0
        published_at: 2026-01-15

    vulnerabilities:

      - id: CVE-2026-1234
        releases: [ 1.0.0 ]
        description: Remote code execution in example-lib
        packages: [ "pkg:npm/example-lib@2.3.0" ]
        reports:
          - reporter: trivy
          - reporter: snyk
        analysis: not reachable
        verdict: not affected
        justification: vulnerable code not in execute path
    """.trimIndent()

/**
 * Builds a Vulnlog YAML whose only report uses the `other` reporter, which is not suppressible
 * — used to exercise the empty-output path of suppress.
 */
internal fun vulnlogYamlOtherReporterOnly(): String =
    """
    ---
    schemaVersion: "1"

    project:
      organization: Acme Corp
      name: Acme Web App
      author: Acme Corp Security Team

    releases:
      - id: 1.0.0
        published_at: 2026-01-15

    vulnerabilities:

      - id: CVE-2026-1234
        releases: [ 1.0.0 ]
        description: Remote code execution in example-lib
        packages: [ "pkg:npm/example-lib@2.3.0" ]
        reports:
          - reporter: other
            source: in-house-scanner
        analysis: not reachable
        verdict: not affected
        justification: vulnerable code not in execute path
    """.trimIndent()

internal fun vulnlogYamlWithoutVulnerabilities(): String =
    """
    ---
    schemaVersion: "1"

    project:
      organization: Acme Corp
      name: Acme Web App
      author: Acme Corp Security Team

    releases:
      - id: 1.0.0
        published_at: 2026-01-15

    vulnerabilities: []
    """.trimIndent()

/**
 * A YAML document missing required fields — used to exercise parse-failure paths.
 */
internal val INVALID_VULNLOG_YAML: String =
    """
    ---
    project:
      organization: Acme Corp
      name: Acme Web App
      author: Acme Corp Security Team
    """.trimIndent()

/**
 * Creates a temporary file that is deleted after [block] returns. Pre-populates [content] when given.
 *
 * @param suffix Defaults to `.vl.yaml` so the file passes Vulnlog's name validation. Override
 *               (e.g. with `.txt`) to exercise the invalid-name path.
 */
internal inline fun <R> withTempFile(
    prefix: String = "vulnlog",
    suffix: String = ".vl.yaml",
    content: String? = null,
    block: (File) -> R,
): R {
    val file = Files.createTempFile(prefix, suffix).toFile()
    return try {
        if (content != null) file.writeText(content)
        block(file)
    } finally {
        file.delete()
    }
}

/**
 * Creates a temporary directory that is recursively deleted after [block] returns.
 */
internal inline fun <R> withTempDir(
    prefix: String = "vulnlog",
    block: (Path) -> R,
): R {
    val dir = Files.createTempDirectory(prefix)
    return try {
        block(dir)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

/**
 * Overrides the `user.dir` system property for the duration of [block]. The CLI commands read this
 * to resolve their default output directory, so tests that exercise the default destination must
 * set it to a temp path rather than polluting the real cwd.
 */
internal inline fun <R> withCwd(
    cwd: Path,
    block: () -> R,
): R {
    val original = System.getProperty("user.dir")
    return try {
        System.setProperty("user.dir", cwd.toAbsolutePath().toString())
        block()
    } finally {
        System.setProperty("user.dir", original)
    }
}

/**
 * Replaces `System.in` with [content] for the duration of [block] and restores it afterwards.
 */
internal inline fun <R> withStdin(
    content: String,
    block: () -> R,
): R {
    val original = System.`in`
    return try {
        System.setIn(content.byteInputStream())
        block()
    } finally {
        System.setIn(original)
    }
}

/** Clikt wraps option help to the terminal width, and the wrap points shift as flags are added. */
internal fun unwrapped(help: String): String = help.replace(Regex("\\s+"), " ")
