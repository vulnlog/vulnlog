// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.gradle

import dev.vulnlog.gradle.internal.failure
import dev.vulnlog.gradle.internal.log
import dev.vulnlog.gradle.internal.severalVulnlogFileInputs
import dev.vulnlog.gradle.internal.writeOrFail
import dev.vulnlog.gradle.validation.validateInputOrFail
import dev.vulnlog.lib.app.report.CompareReportFormat
import dev.vulnlog.lib.app.report.CompareReportOutcome
import dev.vulnlog.lib.app.report.CompareReportRequest
import dev.vulnlog.lib.app.report.generateCompareReport
import dev.vulnlog.lib.io.writeOutput
import dev.vulnlog.lib.render.Message
import dev.vulnlog.lib.render.StatusVerb
import dev.vulnlog.lib.render.formatStatus
import dev.vulnlog.lib.render.renderCompareReportMessages
import dev.vulnlog.lib.render.renderWritten
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.time.Instant

@CacheableTask
abstract class VulnlogCompareReportTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val files: ConfigurableFileCollection

    @get:Input
    @get:Optional
    abstract val format: Property<String>

    @get:Input
    @get:Optional
    abstract val all: Property<Boolean>

    @get:Input
    abstract val tags: SetProperty<String>

    @get:Input
    abstract val vulnIds: SetProperty<String>

    @get:OutputFile
    abstract val outputFile: RegularFileProperty

    @TaskAction
    fun generate() {
        val projects = severalVulnlogFileInputs(name, files.files).map { input -> validateInputOrFail(input).project }
        val request =
            CompareReportRequest(
                tags = tags.get(),
                vulnIds = vulnIds.get(),
                listAll = all.getOrElse(false),
                format = CompareReportFormat.fromToken(format.getOrElse(CompareReportFormat.TABLE.token)),
                generatedAt = Instant.now(),
                vulnlogVersion = BuildInfo.VERSION,
            )

        val outcome = generateCompareReport(projects, request)
        renderCompareReportMessages(outcome).forEach(logger::log)
        when (outcome) {
            is CompareReportOutcome.Failed -> throw failure(outcome)
            is CompareReportOutcome.Generated -> write(outcome.content)
        }
    }

    private fun write(content: String) {
        val out = outputFile.get().asFile
        writeOrFail(writeOutput(out.toPath(), content, createDirectories = true))
        logger.log(renderWritten(out.path))
        logger.log(Message.Status(formatStatus(StatusVerb.WROTE, out.absolutePath)))
    }
}
