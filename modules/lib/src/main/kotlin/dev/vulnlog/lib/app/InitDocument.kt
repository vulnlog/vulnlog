// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.core.createDemoFile
import dev.vulnlog.lib.core.demoProject
import dev.vulnlog.lib.core.init
import dev.vulnlog.lib.document.yaml.YamlWriter
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.SchemaVersion
import dev.vulnlog.lib.model.VulnlogFile

enum class InitTemplate {
    /** Placeholders for the project, and no releases or vulnerabilities. */
    MINIMAL,

    /** The Acme Shop project with sample releases and vulnerabilities. */
    DEMO,
}

/** The driver looks at the target, so the run itself touches no file. */
data class InitRequest(
    /** Null takes the value of the [template], as for [name] and [author]. */
    val organization: String?,
    val name: String?,
    val author: String?,
    /** False for standard output, which has nothing to replace. */
    val targetExists: Boolean,
    val force: Boolean,
    val template: InitTemplate,
)

sealed interface InitOutcome {
    sealed interface Failed : InitOutcome

    /** Replacing a file takes `force`, so a mistyped path cannot wipe an existing Vulnlog file. */
    data object AlreadyExists : Failed

    data class Created(
        val vulnlogFile: VulnlogFile,
        val content: String,
        /** The `project` fields that hold a placeholder, in file order. */
        val placeholderFields: List<String>,
    ) : InitOutcome
}

private val placeholderProject = Project("My Organisation", "My Project", "My Team")

fun initDocument(request: InitRequest): InitOutcome {
    if (request.targetExists && !request.force) return InitOutcome.AlreadyExists
    return when (request.template) {
        InitTemplate.MINIMAL -> {
            val project = completeProject(request, placeholderProject)
            createOutcome(init(SchemaVersion.V1, project), findPlaceholderFields(request))
        }

        InitTemplate.DEMO -> {
            val project = completeProject(request, demoProject)
            createOutcome(createDemoFile(SchemaVersion.V1, project), placeholderFields = emptyList())
        }
    }
}

private fun createOutcome(
    vulnlogFile: VulnlogFile,
    placeholderFields: List<String>,
) = InitOutcome.Created(vulnlogFile, YamlWriter.write(vulnlogFile), placeholderFields)

private fun completeProject(
    request: InitRequest,
    defaults: Project,
): Project =
    Project(
        organization = request.organization ?: defaults.organization,
        name = request.name ?: defaults.name,
        author = request.author ?: defaults.author,
    )

private fun findPlaceholderFields(request: InitRequest): List<String> =
    listOf("organization" to request.organization, "name" to request.name, "author" to request.author)
        .filter { (_, value) -> value == null }
        .map { (field, _) -> field }
