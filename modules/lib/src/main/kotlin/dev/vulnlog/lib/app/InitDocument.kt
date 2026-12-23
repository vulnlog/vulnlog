// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.core.init
import dev.vulnlog.lib.document.yaml.YamlWriter
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.SchemaVersion
import dev.vulnlog.lib.model.VulnlogFile

/** The driver looks at the target, so the run itself touches no file. */
data class InitRequest(
    /** Null takes a placeholder, as for [name] and [author]. */
    val organization: String?,
    val name: String?,
    val author: String?,
    /** False for standard output, which has nothing to replace. */
    val targetExists: Boolean,
    val force: Boolean,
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
    val vulnlogFile = init(SchemaVersion.V1, completeProject(request, placeholderProject))
    return InitOutcome.Created(vulnlogFile, YamlWriter.write(vulnlogFile), findPlaceholderFields(request))
}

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
