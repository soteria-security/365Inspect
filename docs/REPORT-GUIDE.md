# Report Guide

A tour of the HTML report: what each region shows, how the score is derived, and how to read the framework mapping.

The report is a **single self-contained HTML file**. There are no external assets, no CDN references, and no network calls, so it opens from disk and can be handed to a client as one attachment.

Screenshots below are from a synthetic demonstration tenant.

## Overview

![Report overview](../Images/report/report-overview.png)

Top to bottom:

* **Navigation sidebar.** Fixed on the left. A Views group (Summary, All findings, Framework mapping), then collapsible Severity, Services, and Frameworks groups, each with live counts. Selecting a service filters the findings list; selecting it again clears the filter.
* **Header card.** The report title, and a meta line carrying Tenant, Auditor, Inspectors run, Findings, and Auth mode.
* **Export bar.** Dark mode toggle and Export PDF.
* **Tab bar.** Findings and Framework Mapping, each with a count badge.
* **Severity summary cards.** Critical, High, Medium, Low, Info, and a Total. Review Required appears only when present.
* **Assessment score panel.** Covered below.
* **Finding Distribution.** Covered below.
* **Filters bar**, then the findings list.

## Assessment score

![Assessment score panel](../Images/report/report-score-panel.png)

The score is a severity-weighted pass rate:

    Score = 100 x (1 - deducted / possible)

* **`possible`** is the sum of `Impact` weights over inspectors that executed successfully.
* **`deducted`** is the sum of `RiskRating` weights over confirmed findings, grouped by inspector and **capped at that inspector's own possible points**, so one noisy inspector cannot dominate. Overflow beyond the cap is tracked and disclosed as withheld points.

**Weights**

| Severity | Points |
| --- | --- |
| Critical | 10.0 |
| High | 7.5 |
| Medium | 5.0 |
| Low | 2.5 |
| Informational | 0.0 |
| Review Required | 0.0 |

**Bands**

| Band | Range |
| --- | --- |
| Strong | 90 to 100 |
| Moderate | 75 to 89.9 |
| Elevated risk | 50 to 74.9 |
| High risk | below 50 |

What the model deliberately refuses to do:

* **Inspectors that errored or were skipped are excluded from both sides of the ratio** and named in the disclosure line. They are never counted as passes. An assessment that could not evaluate something says so rather than scoring it as clean.
* **Informational and Review Required carry zero weight.** They are not confirmed failures. Review Required items surface through a separate pending-review count.
* **License-gated findings deduct nothing** and are counted separately. The inspector still counts as evaluated, so its possible points stay in the ratio.

The panel shows a radial gauge whose arc length equals the score, a facts column, and a collapsible per-service table with its own score, band, points, inspector count, and finding count. "How is this score calculated?" opens the full methodology, which is also included automatically when the report is printed.

The score object is written separately to `Score_<timestamp>.json`.

## Potential Severity versus Assessed Severity

Every finding's Configuration block shows both:

* **Potential Severity** is the static `Impact` declared in the inspector metadata: how bad this class of finding is in general. It sets the inspector's possible points.
* **Assessed Severity** is the static `RiskRating` declared in the inspector metadata: the rating of the result the inspector reports, falling back to `Impact` when blank. This is the rating the score deducts by and the badge displays, except on a license-gated finding, which displays and scores as Informational.

Both values are declared in the metadata, and no inspector changes either one at run time. They differ in 200 of the 392 inspectors. Most of those report an inventory for review: the potential severity is scored, but the result is Review Required or Informational and deducts nothing. Where the assessed severity is higher than the potential severity, the deduction is still capped at the inspector's possible points.

## Finding Distribution

![Finding distribution](../Images/report/report-distribution.png)

A donut of findings per **service**, not per severity, with a center total and a legend giving each service's count and share. A finding that affects more than one service is counted under each, so the attributions exceed the finding count. The footnote states this explicitly.

## Filtering and search

![Filters and findings list](../Images/report/report-filters.png)

* **Severity**, **Service**, and **Framework** multi-selects, kept in sync with the sidebar groups.
* **Licensing** filter, shown only when the run produced gated findings.
* **Search** across title, description, remediation, inspector ID, inspector name, and affected object names.
* **Showing N of M** counter and a **Clear** button.

## A finding

![Expanded finding card](../Images/report/report-finding-card.png)

Collapsed, each card shows a severity badge, a License Gated pill where it applies, the title, and a chip row with the inspector ID, inspector name, affected services, and potential severity. Selecting the header expands it.

Expanded, in order:

1. **Description.**
2. **Configuration.** Default Value, Expected Value, Potential Severity, Assessed Severity, and License Requirement when gated.
3. **Affected Objects (N).** Nested values and property groups. The first 15 appear inline; past that, a flyout panel lists all of them, and printing includes every one.
4. **Remediation**, with a clickable effort badge.
5. **PowerShell Remediation**, syntax highlighted.
6. **User Impact**, one line per audience with a severity pill.
7. **Admin Center** deep links.
8. **Framework Mappings**, as colour-coded control tags.
9. **Framework Details**, per-framework accordions with control names and descriptions.
10. **References.**

The effort badge opens a panel describing estimated time, complexity, coordination, and risk for that effort tier:

![Remediation effort flyout](../Images/report/report-effort-flyout.png)

## Framework Mapping

![Framework mapping tab](../Images/report/report-framework-mapping.png)

The second tab rolls every inspector's declared control mappings into a verdict per control.

**How a verdict is reached.** Each control lists the checks that produce evidence for it, and each check carries the outcome of its inspector:

| Verdict | Rule |
| --- | --- |
| **Satisfied** | Every mapped check passed |
| **Not satisfied** | At least one mapped check raised a confirmed finding |
| **Partially evidenced** | Some mapped checks passed, none failed, and the rest were not evaluated |
| **Inconclusive** | No mapped check passed and none failed: all were gated, errored, skipped, or warning |

The important property is that **a check which never ran can never produce a pass**. Inconclusive exists specifically so that skipped and errored checks stay out of the satisfied count rather than inflating it.

**Reading the table.** Four verdict cards at the top filter the tables when selected. Each framework is a collapsible accordion with a tally. Inside, a Control / Title / Verdict / Evidence from table lists each control and the inspectors backing it. Selecting a check ID jumps to that finding on the Findings tab, expands it, and highlights it.

**Scope.** Coverage is evidentiary, not certification. Only recommendations that at least one inspector maps to appear, and only recommendations with at least one evaluated check in this run. A recommendation absent from the table was not assessed; its absence is not a pass. A final section lists checks carrying no framework mapping.

**Framework mapped:** CIS Microsoft 365 Foundations Benchmark v7.0.0, and no other. 176 of the 392 inspectors evidence at least one of its recommendations. The rest check conditions the benchmark does not cover and appear in the unmapped section.

## License gating

Findings that depend on a license the tenant does not hold are marked rather than reported as failures. There are two independent mechanisms.

**Tenant catalog check, after the run.** The harness reads the tenant's subscribed SKUs and service plans and compares each finding's declared `LicenseRequirement` against them. A gated finding is flagged, rendered as INFO regardless of its real rating, labelled with a License Gated pill, and scored at zero. The run prints one line per gated finding.

**License check, inside an inspector.** An inspector that confirms the tenant lacks the license, either from the catalog before calling or from the endpoint's response, returns the finding with a `Not licensed` evidence line naming the required license, or `Not available in this cloud` when the capability is not published in the tenant's national cloud. The harness treats it exactly like a catalog-gated finding: INFO, the License Gated pill, and zero deduction. Only HTTP 402, and 400 or 403 whose message matches a narrow licensing pattern, qualify. A plain authorization 403 deliberately does not match, because that indicates a defect in the application registration and must surface as an error.

**The catalog check fails open.** A blank, "Not Applicable", or unrecognized `LicenseRequirement` never gates, and the catalog check is disabled entirely if the license catalog cannot be read. A wrong requirement string therefore leaves the finding reported normally, rather than silently suppressing it. The inspector check does not depend on `LicenseRequirement`.

Note that the CSV, XML, and JSON reports ignore gating and show the original severity.

## Interactive features

* **Dark mode.** Toggle in the export bar; the choice persists in browser local storage, and the first load follows the operating system preference.

  ![Dark mode](../Images/report/report-dark-mode.png)

* **Export PDF.** Calls the browser's own print-to-PDF. The print stylesheet hides the sidebar, filters, and flyouts, expands every finding card, reveals all affected objects past the inline cap, opens the per-service score table and the framework accordions, adds a branded header, and forces light chrome even when printing from dark mode.
* **Flyout panels.** Remediation effort, the full affected-objects list, and the score methodology. Escape closes them.
* **Keyboard and pointer.** Escape closes flyouts; clicking outside a dropdown closes it.

## Validating template changes

`Validate-ReportListRendering.ps1` is a regression test for the report's list markup. Two CSS rules in the template compete over how lists render, and the override must stay in place and in order.

    .\Validate-ReportListRendering.ps1
    .\Validate-ReportListRendering.ps1 -ReportPath <path to a generated report>
    .\Validate-ReportListRendering.ps1 -Quiet

It prints pass or fail per assertion and exits non-zero on failure. It validates markup and CSS only; it cannot confirm visual appearance, so open a report in a browser after template changes.
