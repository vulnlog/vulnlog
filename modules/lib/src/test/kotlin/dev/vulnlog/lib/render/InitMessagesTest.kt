// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.InitOutcome
import dev.vulnlog.lib.core.init
import dev.vulnlog.lib.model.Project
import dev.vulnlog.lib.model.SchemaVersion
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class InitMessagesTest :
    FunSpec({

        test("renderInitFailure names the existing file and the driver's option to replace it") {
            val failure = renderInitFailure(InitOutcome.AlreadyExists, "vulnlog.yaml", "--force")

            failure shouldBe Failure("the file vulnlog.yaml already exists", "pass --force to replace it")
        }

        test("renderCreated names the placeholders to replace, if any") {
            val file = init(SchemaVersion.V1, Project("acme", "widget", "alice"))
            val complete = InitOutcome.Created(file, content = "", placeholderFields = emptyList())
            val incomplete = complete.copy(placeholderFields = listOf("name", "author"))

            val messages = listOf(complete, incomplete).map { renderCreated(it, "vulnlog.yaml") }

            val created = listOf(Message.Verbose("wrote vulnlog.yaml"), Message.Status("Created: vulnlog.yaml"))
            messages shouldBe
                listOf(
                    created,
                    created + Message.Status("  hint: replace the placeholders in project: name, author"),
                )
        }
    })
