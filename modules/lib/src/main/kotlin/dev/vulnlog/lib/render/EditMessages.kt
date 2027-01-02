// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.render

import dev.vulnlog.lib.app.EditError

/** Shared by every command that edits a Vulnlog file, so the same error reads the same everywhere. */
internal fun renderEditError(
    target: String,
    error: EditError,
): Failure =
    Failure(
        listOfNotNull(target, error.path, error.message.removeSuffix(".")).joinToString(": "),
        "no file was changed, correct this and run the command again",
    )
