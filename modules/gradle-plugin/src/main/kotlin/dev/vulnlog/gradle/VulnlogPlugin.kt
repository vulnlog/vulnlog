// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.gradle

import dev.vulnlog.lib.app.report.ChangelogFormat
import dev.vulnlog.lib.app.report.CompareReportFormat
import dev.vulnlog.lib.app.report.ImpactReportFormat
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.file.RegularFile

class VulnlogPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val extension = project.extensions.create("vulnlog", VulnlogExtension::class.java)

        project.tasks.register("vulnlogInit", VulnlogInitTask::class.java) { task ->
            task.description = "Initiate a new Vulnlog YAML file."
            task.group = "vulnlog"
            task.organization.convention(project.propertyOrNull("vulnlog.organization"))
            task.projectName.convention(project.propertyOrNull("vulnlog.name"))
            task.author.convention(project.propertyOrNull("vulnlog.author"))
            task.outputFile.convention(
                project.layout.projectDirectory.file(project.propertyOrNull("vulnlog.output") ?: "vulnlog.yaml"),
            )
            task.force.convention(
                project.propertyOrNull("vulnlog.force")?.toBoolean() ?: false,
            )
        }

        project.tasks.register("vulnlogValidate", VulnlogValidateTask::class.java) { task ->
            task.description = "Validate Vulnlog YAML files."
            task.group = "vulnlog"
            task.files.from(extension.files)
            task.strict.convention(extension.validate.strict)
        }

        project.tasks.register("vulnlogFormat", VulnlogFmtTask::class.java) { task ->
            task.description = "Format Vulnlog YAML files to the canonical style."
            task.group = "vulnlog"
            task.files.from(extension.files)
            task.check.convention(extension.fmt.check)
        }

        project.tasks.register("vulnlogSuppress", VulnlogSuppressTask::class.java) { task ->
            task.description = "Generate suppression files."
            task.group = "vulnlog"
            task.files.from(extension.files)
            task.reporter.convention(extension.suppress.reporter)
            task.asOf.convention(extension.suppress.asOf)
            task.tags.convention(extension.suppress.tags)
            task.outputDir.convention(
                extension.suppress.outputDir.orElse(project.layout.buildDirectory.dir("vulnlog/suppressions")),
            )
            task.format.convention(extension.suppress.format)
        }

        project.tasks.register("vulnlogImpactReport", VulnlogImpactReportTask::class.java) { task ->
            task.description = "Generate an impact report as HTML, JSON or a table."
            task.group = "vulnlog"
            task.files.from(extension.files)
            task.format.convention(
                extension.report.impact.format
                    .orElse(ImpactReportFormat.HTML.token),
            )
            task.reporter.convention(extension.report.impact.reporter)
            task.asOf.convention(extension.report.impact.asOf)
            task.tags.convention(extension.report.impact.tags)
            task.states.convention(extension.report.impact.states)
            task.verdicts.convention(extension.report.impact.verdicts)
            task.dispositions.convention(extension.report.impact.dispositions)
            task.vulnIds.convention(extension.report.impact.vulnIds)
            task.ecosystems.convention(extension.report.impact.ecosystems)
            task.outputFile.convention(
                extension.report.impact.outputFile
                    .orElse(task.format.map { token -> project.impactReportFile(token) }),
            )
        }

        val changelog = extension.report.changelog
        project.tasks.register("vulnlogChangelogReport", VulnlogChangelogReportTask::class.java) { task ->
            task.description = "Report which vulnerabilities each release fixed."
            task.group = "vulnlog"
            task.files.from(extension.files)
            task.format.convention(changelog.format.orElse(ChangelogFormat.TEXT.token))
            task.brief.convention(changelog.brief.orElse(false))
            task.fixedIn.convention(changelog.fixedIn)
            task.reporter.convention(changelog.reporter)
            task.asOf.convention(changelog.asOf)
            task.tags.convention(changelog.tags)
            task.outputFile.convention(
                changelog.outputFile.orElse(task.format.map { token -> project.changelogReportFile(token) }),
            )
        }

        val compare = extension.report.compare
        project.tasks.register("vulnlogCompareReport", VulnlogCompareReportTask::class.java) { task ->
            task.description = "Report which vulnerabilities the Vulnlog files treat differently."
            task.group = "vulnlog"
            task.files.from(extension.files)
            task.format.convention(compare.format.orElse(CompareReportFormat.TABLE.token))
            task.all.convention(compare.all.orElse(false))
            task.tags.convention(compare.tags)
            task.vulnIds.convention(compare.vulnIds)
            task.outputFile.convention(
                compare.outputFile.orElse(task.format.map { token -> project.compareReportFile(token) }),
            )
        }

        val openVex =
            project.tasks.register("vulnlogOpenVex", VulnlogOpenVexTask::class.java) { task ->
                task.description = "Generate an OpenVEX document. (Incubating feature)"
                task.group = "vulnlog"
                task.files.from(extension.files)
                task.release.convention(extension.vex.openvex.release)
                task.tags.convention(extension.vex.openvex.tags)
                task.baseline.convention(extension.vex.openvex.baseline)
                task.outputFile.convention(
                    extension.vex.openvex.outputFile
                        .orElse(project.layout.buildDirectory.file("vulnlog/vex.json")),
                )
            }

        project.tasks.register("vulnlogOpenVexUpdate", VulnlogOpenVexUpdateTask::class.java) { task ->
            task.description = "Copy the generated OpenVEX document over the baseline. (Incubating feature)"
            task.group = "vulnlog"
            task.generatedFile.convention(openVex.flatMap { it.outputFile })
            task.baseline.convention(extension.vex.openvex.baseline)
        }
    }
}

/** Default report location, named after the format so the extension always matches the content. */
private fun Project.changelogReportFile(formatToken: String): RegularFile =
    layout.buildDirectory
        .file("vulnlog/vulnlog-changelog.${ChangelogFormat.fromToken(formatToken).fileExtension}")
        .get()

/** Default report location, named after the format so the extension always matches the content. */
private fun Project.impactReportFile(formatToken: String): RegularFile =
    layout.buildDirectory
        .file("vulnlog/vulnlog-impact-report.${ImpactReportFormat.fromToken(formatToken).fileExtension}")
        .get()

private fun Project.compareReportFile(formatToken: String): RegularFile =
    layout.buildDirectory
        .file("vulnlog/vulnlog-compare-report.${CompareReportFormat.fromToken(formatToken).fileExtension}")
        .get()

private fun Project.propertyOrNull(name: String): String? = providers.gradleProperty(name).orNull
