// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.parameters.arguments.ArgumentTransformContext
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.arguments.convert
import com.github.ajalt.clikt.parameters.arguments.multiple
import com.github.ajalt.clikt.parameters.options.convert
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.required
import com.github.ajalt.clikt.parameters.options.unique
import com.github.ajalt.clikt.parameters.types.choice
import com.github.packageurl.PackageURL
import dev.vulnlog.cli.shell.validation.validateInputOrFail
import dev.vulnlog.lib.app.AddOutcome
import dev.vulnlog.lib.app.AddRequest
import dev.vulnlog.lib.app.NewEntryOutcome
import dev.vulnlog.lib.app.addVulnerability
import dev.vulnlog.lib.app.newVulnerabilityEntry
import dev.vulnlog.lib.core.canonical
import dev.vulnlog.lib.core.parsePurl
import dev.vulnlog.lib.core.parseReporter
import dev.vulnlog.lib.core.parseVulnId
import dev.vulnlog.lib.core.verdict.VerdictRequest
import dev.vulnlog.lib.document.AddVulnerabilityOptions
import dev.vulnlog.lib.io.FileInputOption
import dev.vulnlog.lib.io.writeOutput
import dev.vulnlog.lib.model.Disposition
import dev.vulnlog.lib.model.Purl
import dev.vulnlog.lib.model.Release
import dev.vulnlog.lib.model.ReporterType
import dev.vulnlog.lib.model.Severity
import dev.vulnlog.lib.model.Tag
import dev.vulnlog.lib.model.VerdictKind
import dev.vulnlog.lib.model.VexJustification
import dev.vulnlog.lib.model.VulnId
import dev.vulnlog.lib.render.renderAddFailure
import dev.vulnlog.lib.render.renderAddMessages
import dev.vulnlog.lib.render.renderAddStatus
import dev.vulnlog.lib.render.renderNewEntryFailure
import dev.vulnlog.lib.render.renderWritten
import java.time.LocalDate

class AddCommand : CliktCommand(name = "add") {
    override fun help(context: Context): String =
        """
        |Add a new vulnerability entry to one or more Vulnlog files.
        |If no Vulnlog file is specified, the entry is printed to STDOUT.
        """.trimMargin()

    val destinations: List<FileInputOption.File> by argument(
        help =
            """
            Target Vulnlog file(s) to create the vulnerability in. If not specified, the entry is printed to STDOUT.
            """.trimIndent(),
    ).convert(conversion = ArgumentTransformContext::toInputFile)
        .multiple(required = false)

    val vulnId: VulnId by option(
        "--vuln-id",
        help = "Vulnerability ID for the new entry.",
    ).convert { parseVulnId(it) }
        .required()

    val name: String? by option(
        "--name",
        help = "Common name for the vulnerability (e.g. Log4Shell).",
    )

    val aliases: Set<VulnId> by option(
        "--alias",
        help = "Alternative identifier for the entry (repeatable).",
    ).convert { parseVulnId(it) }
        .multiple(required = false)
        .unique()

    val releases: Set<Release> by option(
        "--release",
        help =
            """
            Release to set for the vulnerability entry (repeatable). If not specified, the latest release is used.
            """.trimIndent(),
    ).convert { Release(it) }
        .multiple(required = false)
        .unique()

    val packages: Set<Purl> by option(
        "--package",
        help = "Package URL (PURL) the vulnerability affects (repeatable).",
    ).convert { parsePurl(PackageURL(it)) }
        .multiple(required = false)
        .unique()

    val tags: Set<Tag> by option(
        "--tag",
        help = "Tag to add to the vulnerability entry (repeatable).",
    ).convert { Tag(it) }
        .multiple(required = false)
        .unique()

    val reporters: Set<ReporterType> by option(
        "--reporter",
        help = "Reporter of the vulnerability (repeatable). Each report date is set to the current date.",
    ).convert { parseReporter(it) }
        .multiple(required = false)
        .unique()

    val description: String? by option(
        "--description",
        help = "Short description of the vulnerability.",
    )

    val analysis: String? by option(
        "--analysis",
        help = "Analysis and rationale for the triage decision.",
    )

    val analyzedAt: LocalDate? by option(
        "--analyzed-at",
        help = "Date the analysis was performed (yyyy-MM-dd).",
    ).convert { LocalDate.parse(it) }

    val verdict: VerdictKind? by option(
        "--verdict",
        help = "Triage verdict for the entry.",
    ).choice(listOf(VerdictKind.AFFECTED, VerdictKind.NOT_AFFECTED).associateBy { it.canonical() })

    val severity: Severity? by option(
        "--severity",
        help = "Severity of an 'affected' verdict, which needs one.",
    ).choice(Severity.entries.associateBy { canonical(it) })

    val disposition: Disposition? by option(
        "--disposition",
        help = "Remediation intent for an 'affected' verdict.",
    ).choice(Disposition.entries.associateBy { canonical(it) })

    val justification: VexJustification? by option(
        "--justification",
        help = "VEX justification of a 'not affected' verdict, which needs one.",
    ).choice(VexJustification.entries.associateBy { canonical(it) })

    val comment: String? by option(
        "--comment",
        help = "Free-text comment stored with the entry.",
    )

    override fun run() {
        val entry =
            AddVulnerabilityOptions(
                vulnId = vulnId,
                name = name,
                aliases = aliases,
                releases = releases,
                packages = packages,
                tags = tags,
                reporters = reporters,
                description = description,
                analysis = analysis,
                analyzedAt = analyzedAt,
                verdict = VerdictRequest(verdict, severity, disposition, justification),
                comment = comment,
            )
        val request = AddRequest(entry, LocalDate.now())

        if (destinations.isEmpty()) {
            when (val outcome = newVulnerabilityEntry(request)) {
                is NewEntryOutcome.Failed -> failWith(renderNewEntryFailure(outcome), exitCode(outcome))
                is NewEntryOutcome.Created -> echo(outcome.content)
            }
            return
        }

        val outcomes = destinations.map { input -> addVulnerability(validateInputOrFail(input).project, request) }
        // Every destination is decided before the first write, so a refusal leaves all files as they were.
        val failed = outcomes.filterIsInstance<AddOutcome.Failed>()
        if (failed.isNotEmpty()) failWith(failed.flatMap(::renderAddFailure), exitCode(failed.first()))
        outcomes.filterIsInstance<AddOutcome.Written>().forEach(::write)
    }

    private fun write(outcome: AddOutcome.Written) {
        renderAddMessages(outcome).forEach(::echoMessage)
        val path = requireNotNull(outcome.document.path) { "add destinations are always files" }
        writeOrFail(writeOutput(path, outcome.content))
        echoMessage(renderWritten(outcome.document.source))
        echoMessage(renderAddStatus(outcome))
    }
}
