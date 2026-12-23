// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import com.github.packageurl.PackageURL
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.PurlEntry
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReleaseEntry
import dev.vulnlog.lib.model.ReportEntry
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Resolution
import dev.vulnlog.lib.model.SchemaVersion
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.TagEntry
import dev.vulnlog.lib.model.Verdict
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.model.VulnerabilityEntry
import dev.vulnlog.lib.model.VulnlogFile
import java.time.LocalDate

val demoProject = Project("Acme Corp", "Acme Shop", "Acme Product Security Team")

private val container = TagEntry(Tag("container"), "Container image that bundles all components")
private val previousRelease =
    createRelease(
        version = "4.2.0",
        publicationDate = LocalDate.of(2026, 3, 2),
        digest = "cf9066b0fcef66d545007bd33b5d8d59e7434e37c2a23d19a3075fdb6f0b48b9",
    )
private val latestRelease =
    createRelease(
        version = "4.3.0",
        publicationDate = LocalDate.of(2026, 6, 15),
        digest = "23a5bff22a95119dc4bcef9422a20038eb3c2fd355f03928b02791273ff1cc27",
    )

/**
 * Creates a Vulnlog file with sample data to learn from: two releases, and one entry each that is under investigation,
 * not affected, and fixed. Together they give every command something to show.
 */
fun createDemoFile(
    schemaVersion: SchemaVersion,
    project: Project,
): VulnlogFile =
    VulnlogFile(
        schemaVersion = schemaVersion,
        project = project,
        tags = listOf(container),
        releases = listOf(previousRelease, latestRelease),
        vulnerabilities = listOf(underInvestigation(), notAffected(), fixed()),
    )

private fun createRelease(
    version: String,
    publicationDate: LocalDate,
    digest: String,
) = ReleaseEntry(
    id = Release(version),
    publicationDate = publicationDate,
    purls = listOf(PurlEntry(parsePurl(PackageURL("pkg:oci/acme-shop@sha256:$digest")), tags = listOf(container.id))),
)

private fun underInvestigation() =
    VulnerabilityEntry(
        id = VulnId.Cve("CVE-2023-32681"),
        description = "Proxy-Authorization header leak in requests",
        releases = listOf(latestRelease.id),
        packages = listOf(parsePurl(PackageURL("pkg:pypi/requests@2.28.2"))),
        reports = listOf(ReportEntry(ReporterType.GITHUB_DEPENDABOT, LocalDate.of(2026, 7, 14))),
        tags = listOf(container.id),
        verdict = Verdict.UnderInvestigation,
    )

private fun notAffected() =
    VulnerabilityEntry(
        id = VulnId.Cve("CVE-2022-42889"),
        name = "Text4Shell",
        description = "Remote code execution through string interpolation in Apache Commons Text",
        releases = listOf(previousRelease.id, latestRelease.id),
        packages = listOf(parsePurl(PackageURL("pkg:maven/org.apache.commons/commons-text@1.9"))),
        reports = listOf(ReportEntry(ReporterType.DEPENDENCY_CHECK, LocalDate.of(2026, 5, 20))),
        tags = listOf(container.id),
        analysis =
            "Acme Shop only uses StringEscapeUtils from Commons Text. The server never calls StringSubstitutor, " +
                "which performs the vulnerable interpolation.",
        analyzedAt = LocalDate.of(2026, 5, 21),
        verdict = Verdict.NotAffected(VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH),
    )

private fun fixed() =
    VulnerabilityEntry(
        id = VulnId.Cve("CVE-2021-44228"),
        name = "Log4Shell",
        description = "Remote code execution through JNDI lookups in Apache Log4j",
        releases = listOf(previousRelease.id),
        packages = listOf(parsePurl(PackageURL("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))),
        reports = listOf(ReportEntry(ReporterType.GRYPE, LocalDate.of(2026, 3, 10))),
        tags = listOf(container.id),
        analysis =
            "The server logs the User-Agent header with log4j-core 2.14.1. A crafted header triggers a JNDI lookup " +
                "and runs attacker-controlled code.",
        analyzedAt = LocalDate.of(2026, 3, 11),
        verdict = Verdict.Affected(Severity.CRITICAL, Disposition.WILL_FIX),
        resolution =
            Resolution(
                release = latestRelease.id,
                at = latestRelease.publicationDate,
                note = "Updated log4j-core from 2.14.1 to 2.17.1",
            ),
    )
