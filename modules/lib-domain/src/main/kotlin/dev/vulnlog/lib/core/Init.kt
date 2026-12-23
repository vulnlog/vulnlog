// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.SchemaVersion
import dev.vulnlog.lib.model.VulnlogFile

/** Creates the smallest valid Vulnlog file: the [project], without releases and vulnerabilities. */
fun init(
    schemaVersion: SchemaVersion,
    project: Project,
): VulnlogFile =
    VulnlogFile(
        schemaVersion = schemaVersion,
        project = project,
        releases = emptyList(),
        vulnerabilities = emptyList(),
    )
