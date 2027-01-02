// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import dev.vulnlog.lib.fixtures.cve
import dev.vulnlog.lib.fixtures.ghsa
import dev.vulnlog.lib.fixtures.vulnerability
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly

class VulnlogFileHelpersTest :
    FunSpec({

        test("findEntryByIdOrAlias finds an entry by either, and nothing for an unknown ID") {
            val first = vulnerability(cve("CVE-2026-0001"))
            val second = vulnerability(cve("CVE-2026-0002"), aliases = listOf(ghsa("GHSA-1111-2222-3333")))
            val ids = listOf(cve("CVE-2026-0001"), ghsa("GHSA-1111-2222-3333"), cve("CVE-2026-0003"))

            val found = ids.map { id -> findEntryByIdOrAlias(listOf(first, second), id) }

            found shouldContainExactly listOf(first, second, null)
        }
    })
