// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.parameters.arguments.ArgumentTransformContext
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.arguments.convert
import com.github.ajalt.clikt.parameters.arguments.multiple
import com.github.ajalt.clikt.parameters.arguments.validate
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.types.enum
import dev.vulnlog.cli.BuildInfo
import dev.vulnlog.cli.shell.validation.validateInputOrFail
import dev.vulnlog.lib.app.report.CompareReportFormat
import dev.vulnlog.lib.app.report.CompareReportOutcome
import dev.vulnlog.lib.app.report.CompareReportRequest
import dev.vulnlog.lib.app.report.generateCompareReport
import dev.vulnlog.lib.io.FileInputOption
import dev.vulnlog.lib.render.renderCompareReportFailure
import dev.vulnlog.lib.render.renderCompareReportMessages
import java.time.Instant

class CompareReportCommand : CliktCommand(name = "compare") {
    override fun help(context: Context): String =
        "List the vulnerabilities that several Vulnlog files of one project treat differently, " +
            "for example the files of its release lines."

    override fun helpEpilog(context: Context): String =
        """
        |Examples:
        |
        |List what differs between two release lines.
        |
        |vulnlog report compare acme-shop-3.vl.yaml acme-shop.vl.yaml
        |
        |List every vulnerability, also those without a difference.
        |
        |vulnlog report compare acme-shop-3.vl.yaml acme-shop.vl.yaml --all
        |
        |Write the differences as JSON for another tool.
        |
        |vulnlog report compare acme-shop-3.vl.yaml acme-shop.vl.yaml --format json
        """.trimMargin()

    val inputs: List<FileInputOption.File> by argument(help = "Two or more Vulnlog files to compare.")
        .convert(conversion = ArgumentTransformContext::toInputFile)
        .multiple(required = true)
        .validate { inputs -> if (inputs.size < 2) fail("Pass at least two files to compare.") }

    val listAll: Boolean by option(
        "--all",
        help = "List every vulnerability, also those without a difference.",
    ).flag()

    val format: CompareReportFormat by option(
        "--format",
        metavar = "<format>",
        help = "Output format: table or json. Defaults to table.",
    ).enum<CompareReportFormat> { it.token }
        .default(CompareReportFormat.TABLE)

    val tagsRequest: Set<String> by tagFilterOption()

    val vulnIdsRequest: Set<String> by vulnIdFilterOption()

    override fun run() {
        val projects = inputs.map { input -> validateInputOrFail(input).project }
        val request =
            CompareReportRequest(
                tags = tagsRequest,
                vulnIds = vulnIdsRequest,
                listAll = listAll,
                format = format,
                generatedAt = Instant.now(),
                vulnlogVersion = BuildInfo.VERSION,
            )

        val outcome = generateCompareReport(projects, request)
        renderCompareReportMessages(outcome).forEach(::echoMessage)
        when (outcome) {
            is CompareReportOutcome.Failed -> failWith(renderCompareReportFailure(outcome), exitCode(outcome))
            is CompareReportOutcome.Generated ->
                echo(outcome.content, trailingNewline = !outcome.content.endsWith("\n"))
        }
    }
}
