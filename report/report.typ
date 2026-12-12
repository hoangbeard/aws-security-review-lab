// AWS Security Review: Sample Findings Report.
// Findings come from ../findings/findings.yaml, scan excerpts from ../findings/evidence.yaml and
// terms from glossary.yaml. Build with scripts/build_report.sh.

#let data = yaml("../findings/findings.yaml")
#let evidence = yaml("../findings/evidence.yaml")
#let glossary = yaml("glossary.yaml")
// Another engagement file can be chosen with --input engagement=<path>.
#let engagement = yaml(sys.inputs.at("engagement", default: "engagement.yaml"))

#let doc-title = "AWS Security Review: Sample Findings Report"
#let doc-date = "12 December 2026"
#let doc-version = "1.0"
#let author = "HoangBeard"

// ---------------------------------------------------------------- Colours and helpers
#let navy = rgb("#1f2a44")
#let blue = rgb("#1d4ed8")
#let amber = rgb("#b45309")
#let muted = luma(100)
#let hairline = luma(205)
#let head-fill = rgb("#e8ecf4")

// The report is laid out the same way for one account or for many.
#let accounts = engagement.accounts
#let extra-affected = engagement.at("extra_affected", default: (:))
#let findings = data.findings.map(f => f + (affected: f.affected + extra-affected.at(f.id, default: ())))
#let resources = data.scope.resources + engagement.at("extra_resources", default: ())
#for x in findings.map(f => f.affected).flatten() + resources {
  assert(accounts.any(a => a.code == x.account), message: "unknown account code: " + x.account)
}
#let many = accounts.len() > 1
#let regions = accounts.map(a => a.regions).flatten().dedup().join(", ")

#let sev-levels = ("Critical", "High", "Medium", "Low")
#let sev-color(s) = if s == "Critical" { rgb("#b91c1c") } else if s == "High" { rgb("#c2410c") } else if s == "Medium" { rgb("#a16207") } else { blue }
// Every box in the report has the same corner.
#let corner = 4pt

#let pill(s) = box(fill: sev-color(s), inset: (x: 5pt), outset: (y: 3pt), radius: 3pt, text(fill: white, size: 7.5pt, weight: "bold", s))
#let found(d) = if d == "prowler" { "Scan" } else if d == "manual" { "Manual" } else { "Scan + manual" }
#let count(s) = findings.filter(f => f.severity == s).len()
#let ordered = findings.sorted(key: f => (sev-levels.position(l => l == f.severity)) * 100 + int(f.id.slice(1)))

// Internal jumps are the only clickable things in this document.
#let jump(target, body) = link(label(target), text(fill: blue, underline(body)))
#let fid(id) = jump("f-" + id, id)
#let fids(ids) = if ids.len() == 0 [None] else { ids.map(fid).join(", ") }
#let aid(code) = jump("acct-" + code, code)
#let codes-of(f) = accounts.map(a => a.code).filter(c => f.affected.any(x => x.account == c))
#let aids(codes) = codes.map(aid).join(", ")
#let findings-of(code) = ordered.filter(f => code in codes-of(f))

#let code(src, lang: none) = block(width: 100%, fill: luma(246), stroke: 0.6pt + luma(220), radius: corner, inset: 6.5pt, raw(src.trim(), block: true, lang: lang))
#let url(u) = block(width: 100%, above: 3pt, below: 6pt, fill: luma(247), radius: corner, inset: (x: 5pt, y: 5pt), text(font: "Menlo", size: 6.4pt, fill: navy, u))
#let note(body) = block(width: 100%, fill: rgb("#eef2ff"), stroke: (left: 2.5pt + blue), radius: corner, inset: 9pt, body)

#let text-width = 17cm

// Every data row of an overview table gets the height of its tallest cell, so rows stay even.
#let column-widths(columns) = {
  let fixed = columns.filter(c => type(c) == length).sum(default: 0pt)
  let shares = columns.filter(c => type(c) == fraction).map(c => c / 1fr).sum(default: 1)
  columns.map(c => if type(c) == length { c } else { (text-width - fixed) * (c / 1fr) / shares })
}
#let row-height(columns, cells, x, y) = {
  let widths = column-widths(columns)
  let heights = cells.enumerate().map(((i, c)) => measure(block(width: widths.at(calc.rem(i, columns.len())) - 2 * x, c)).height)
  calc.max(..heights) + 2 * y
}
// With --input layout=check, cells that wrap onto a second line are listed by "typst query".
#let report-wraps(columns, cells, x) = if "layout" in sys.inputs {
  let widths = column-widths(columns)
  for (i, c) in cells.enumerate() {
    if measure(block(width: widths.at(calc.rem(i, columns.len())) - 2 * x, c)).height > 12pt [#metadata(c) <wrapped>]
  }
}

#let facts(pad: 5pt, ..cells) = context {
  let columns = (4.4cm, 1fr)
  let body = cells.pos()
  report-wraps(columns, body, 7pt)
  table(
    columns: columns,
    rows: row-height(columns, body, 7pt, pad),
    align: left + horizon,
    stroke: 0.5pt + hairline,
    inset: (x: 7pt, y: pad),
    fill: (x, y) => if x == 0 { luma(245) },
    ..body,
  )
}
// equal: false is for finding lists, where a long name may take a second line.
#let grid-table(columns, header, pad: 5pt, equal: true, size: 9.5pt, body-fill: none, ..cells) = {
  // set the size before "context", so that cells are measured at the size they are printed in
  set text(size: size)
  context {
  let body = cells.pos()
  if equal { report-wraps(columns, body, 5pt) }
  table(
    columns: columns,
    rows: if equal { (auto, row-height(columns, body, 5pt, pad)) } else { auto },
    align: left + horizon,
    stroke: 0.5pt + hairline,
    inset: (x: 5pt, y: pad),
    fill: (x, y) => if y == 0 { head-fill } else if body-fill != none { body-fill(x, y) },
    table.header(..header.map(h => text(weight: "bold", h))),
    ..body,
  )
  }
}
// Short tables stay on one page. split: true lets a long table continue on the next one.
#let tbl(caption, body, split: false) = {
  let item = figure(kind: table, supplement: [Table], caption: caption, body)
  if split { item } else { block(breakable: false, width: 100%, item) }
}
// The lists at the front show a shorter caption than the one under the picture.
#let in-lists = state("in-lists", false)
#let flex(long, short) = context if in-lists.get() { short } else { long }

#let nav-button(target, body, filled: false) = link(label(target), box(
  inset: (x: 7pt),
  outset: (y: 3.5pt),
  radius: corner,
  stroke: 0.8pt + navy,
  fill: if filled { navy } else { white },
  text(size: 7.5pt, weight: "bold", fill: if filled { white } else { navy }, body),
))

#let card(body, line: navy, fill: white, inset: 7pt, height: auto) = block(
  width: 100%, height: height, radius: corner, stroke: 0.9pt + line, fill: fill, inset: inset,
  align(left + top, body),
)
// The height that the tallest of several cards needs.
#let card-height(bodies, width, inset) = calc.max(..bodies.map(b => measure(block(width: width - 2 * inset, b)).height)) + 2 * inset

#let arrow = align(center + horizon, text(size: 13pt, fill: navy)[→])

// "section 4" or "section 4.2", with the number taken from the heading that carries the label.
#let secref(name) = context jump(name, [section #numbering("1.1.1", ..counter(heading).at(label(name)))])

// The remediation plan. Each row: days, action, findings, done when.
#let plan = (
  (key: "1", title: "Phase 1: close the doors", intro: "The cheapest changes with the highest effect come first.", rows: (
    ("1 to 3", "Remove the wildcard policy, or remove the user.", ("F01",), "No identity has an inline policy with all actions on all resources."),
    ("1 to 7", "Trust one named role instead of the whole account.", ("F02",), "The trust policy names a role."),
    ("1 to 7", "Block public access on the account and the bucket.", ("F03",), "All four settings are true in both places."),
    ("8 to 14", "Turn on versioning and require TLS on the bucket.", ("F04", "F05"), "Versioning is enabled and plain HTTP is denied."),
    ("8 to 14", "Remove the open SSH rule and require IMDSv2.", ("F06", "F07"), "No rule opens port 22 to everyone and tokens are required."),
    ("15 to 21", "Set the password policy.", ("F12",), "The custom policy is in place."),
    ("15 to 21", "Make the trail cover all regions and validate its log files.", ("F10",), "Both settings are true."),
    ("22 to 30", "Turn on GuardDuty and send its findings to a person.", ("F11",), "A test finding reaches that person."),
  )),
  (key: "2", title: "Phase 2: protect data and secrets", intro: "These changes need planning or a short interruption.", rows: (
    ("31 to 40", "Change the password and move it to Secrets Manager.", ("F09",), "The function reads the secret at run time and holds no password."),
    ("41 to 50", "Turn on encryption by default and replace the root volume.", ("F08",), "The volume is encrypted and the old copies are deleted."),
    ("51 to 60", "Turn on AWS Config, Security Hub CSPM and IAM Access Analyzer.", ("F11",), "All three report results for the region."),
  )),
  (key: "3", title: "Phase 3: make it last", intro: "Without this phase the same issues return with the next change.", rows: (
    ("61 to 70", "Put the secure settings into shared Terraform modules.", ("F03", "F04", "F05", "F08"), "New buckets and disks start secure without extra work."),
    ("71 to 80", "Scan on a schedule and on every infrastructure change.", ("F11",), "A new high finding raises an alert."),
    ("81 to 85", "Review who has wide permissions, and repeat every quarter.", ("F01", "F02"), "There is a named owner and a date for the next review."),
    ("86 to 90", "Re-check against this report.", (), "The final report is issued."),
  )),
)

// Plan items of one finding, as links such as "Item 5.2.1, days 1 to 3".
#let plan-items(id) = context {
  let out = ()
  for phase in plan {
    for (i, row) in phase.rows.enumerate() {
      if id in row.at(2) {
        let number = numbering("1.1.1", ..counter(heading).at(label("phase-" + phase.key)), i + 1)
        out.push(jump("phase-" + phase.key, [#number (days #row.at(0))]))
      }
    }
  }
  out.join(", ")
}

// ---------------------------------------------------------------- Page, text and headings
#let page-header = context {
  let here-page = here().page()
  let before = query(heading.where(level: 1)).filter(x => {
    let at = x.location()
    at.page() < here-page or (at.page() == here-page and at.position().y < 4cm)
  })
  let section = if before.len() > 0 {
    let last = before.last()
    if last.numbering == none { last.body } else [Section #numbering("1", ..counter(heading).at(last.location())). #last.body]
  }
  set text(size: 8pt, fill: muted)
  grid(
    columns: (1fr, auto),
    row-gutter: 5pt,
    align: (left, right),
    text(weight: "bold", fill: navy, doc-title), text(weight: "bold", fill: amber, engagement.banner),
    section, [Version #doc-version, #doc-date],
  )
  v(-3pt)
  line(length: 100%, stroke: 1pt + navy)
}

#let page-footer = context {
  set text(size: 8pt, fill: muted)
  line(length: 100%, stroke: 1pt + navy)
  v(-2pt)
  grid(
    columns: (1fr, auto, 1fr),
    align: (left + horizon, center + horizon, right + horizon),
    [Prepared by #author. Sample report],
    [#nav-button("sec-contents", [↑ Contents]) #h(6pt) #nav-button("sec-overview", [↑ Findings list])],
    [Page #counter(page).display("1/1", both: true)],
  )
}

#let watermark = image("watermark.png", width: 100%, height: 100%)

#set document(title: doc-title, author: author)
#set page(
  paper: "a4",
  margin: (x: 2cm, top: 2.9cm, bottom: 2.3cm),
  header: page-header,
  footer: page-footer,
  background: watermark,
)
#set text(font: "Helvetica Neue", size: 9.5pt, lang: "en", fill: luma(30))
#set par(leading: 0.72em, spacing: 1.15em)
#set list(spacing: 0.85em, indent: 2pt)
#set enum(spacing: 0.95em, indent: 2pt)
#show raw: set text(font: "Menlo", size: 7.2pt)
#show figure.caption: set text(size: 8pt, fill: muted)
#show figure.where(kind: table): set block(breakable: true)
#show figure.where(kind: table): set figure.caption(position: top)
// No external hyperlinks anywhere: an address is text that the reader copies.
#show link: it => if type(it.dest) == str { it.body } else { it }

#set heading(numbering: "1.1.1.1")
#show heading: it => {
  let level = calc.min(it.level, 4) - 1
  if it.level == 1 { pagebreak(weak: true) }
  block(sticky: true, above: (0pt, 18pt, 14pt, 12pt).at(level), below: (14pt, 10pt, 8pt, 7pt).at(level))[
    #set text(size: (18pt, 13pt, 10.5pt, 9.5pt).at(level), weight: "bold", fill: navy)
    #if it.numbering != none [#counter(heading).display(it.numbering)#h(8pt)]#it.body
    #if it.level == 1 { v(-6pt); line(length: 100%, stroke: 0.7pt + hairline) }
  ]
}

// ---------------------------------------------------------------- Cover
#page(header: none, footer: none)[
  #v(3cm)
  #text(size: 9pt, weight: "bold", fill: muted, tracking: 1.5pt)[SAMPLE REPORT]
  #v(2pt)
  #text(size: 30pt, weight: "bold", fill: navy)[AWS Security Review]
  #v(-6pt)
  #text(size: 14pt, fill: muted)[Findings report]
  #v(1cm)
  #block(width: 100%, fill: rgb("#fff7e6"), stroke: 1pt + rgb("#d9a21b"), radius: corner, inset: 14pt)[
    #text(size: 13pt, weight: "bold", engagement.at("notice_title", default: "Lab environment. No client data."))
    #v(1pt)
    #engagement.at("notice", default: "This report was produced from a deliberately misconfigured AWS account built for this purpose. Every finding is intentional. It shows what you receive when you hire me to review your AWS account.")
  ]
  #v(1cm)
  #facts(
    [Prepared for], engagement.client,
    [Engagement reference], engagement.reference,
    [Environment], if many [#accounts.len() AWS accounts (IDs masked)] else [One AWS lab account (ID masked)],
    [Region], regions,
    [Review date], doc-date,
    [Report version], doc-version,
    [Access used], [Read-only role with an External ID and an expiry date],
    [Classification], engagement.classification,
    [Prepared by], [#author, DevSecOps and cloud security],
  )
]

#metadata(none) <sec-contents>
#[
  #show outline.entry.where(level: 1): set text(weight: "bold", fill: navy)
  #show outline.entry.where(level: 1): set block(above: 11pt)
  #outline(title: [Contents], depth: 2, indent: 1.4em)
]

#[
  #in-lists.update(true)
  #set text(size: 8.5pt)
  #heading(level: 1, numbering: none, outlined: false)[List of tables]
  // cap the height at half of the entries, so that both columns come out the same length
  #context block(
    height: calc.ceil((query(figure.where(kind: table)).len() + 1) / 2) * 0.43cm,
    columns(2, gutter: 0.9cm, outline(title: none, target: figure.where(kind: table))),
  )

  #heading(level: 1, numbering: none, outlined: false)[List of figures and evidence excerpts]
  #heading(level: 2, numbering: none, outlined: false)[Figures]
  #outline(title: none, target: figure.where(kind: "diagram"))
  #heading(level: 2, numbering: none, outlined: false)[Evidence excerpts]
  #outline(title: none, target: figure.where(kind: "excerpt"))
  #in-lists.update(false)
]

// ================================================================ 1
= About this report

== Purpose and audience

This report describes the security issues found in #if many [#accounts.len() AWS accounts] else [one AWS account], why each matters, how to fix it and how to confirm the fix. The executive summary is written for decision makers. The finding details are written for the engineers who apply the fixes.

== Document information

#tbl([Document information.], facts(
  pad: 4pt,
  [Version], [#doc-version, #doc-date],
  [Author], author,
  [Client], engagement.client,
  [Engagement reference], engagement.reference,
  [Client contact], engagement.contact,
  [Distribution], engagement.distribution,
  [Classification], engagement.classification,
))

== How to read this report

=== Order of this report

The report starts with what most readers need and ends with the supporting detail.

#tbl([Where to find what.], grid-table(
  (1fr, 6.2cm),
  pad: 4pt,
  ([To know], [Read]),
  [The result and what to do first], secref("sec-summary"),
  [Which issues were found, and why], secref("sec-overview"),
  [Which account has which issue], secref("sec-by-account"),
  [How to fix each issue], secref("sec-details"),
  [When to fix, and what happens next], [#secref("sec-plan") and #secref("sec-after")],
  [What happens to your data], secref("sec-data"),
  [What was reviewed, how and with which tools], [#secref("sec-scope"), #secref("sec-method") and #secref("sec-tools")],
  [Terms and official references], [#secref("sec-glossary") and #secref("sec-refs")],
))

=== Section numbers

Every part has a number, for example 4.2.5. Use that number when you ask a question or refer to a part.

=== Identifiers

Findings are numbered F01 to F12 and root causes RC1 to RC4. Each account has a short code, #accounts.map(a => a.code).join(", "), named in #secref("sec-scope"). The #jump("sec-glossary", [glossary]) explains them.

=== Moving through the document

Text in blue with an underline, such as #fid("F01"), jumps to the matching part when you click it in a PDF reader. The contents and the lists of tables and figures work the same way. Each finding ends with a button back to the findings list, and the two buttons at the foot of each page go back to the contents and to that list.

=== Web addresses

Web addresses are printed as plain text in grey boxes and cannot be clicked. To visit one, select and copy it, paste it into your browser and check that the address bar shows the site you expect, for example docs.aws.amazon.com.

// ================================================================ 2
= Executive summary <sec-summary>

#[
#set par(leading: 0.6em, spacing: 0.8em)
#set enum(spacing: 0.7em)
#show heading.where(level: 2): set block(above: 11pt, below: 7pt)
#show heading.where(level: 3): set block(above: 8pt, below: 5pt)

== Result

The review of #if many [these #accounts.len() AWS accounts] else [this small AWS account] found #findings.len() security issues: #count("Critical") critical, #count("High") high and #count("Medium") medium. The lab was built to hold these issues and contains no real data, but each one is a pattern that is common in real accounts and would matter there.

*Reviewed:* #if many [#accounts.len() AWS accounts (IDs masked)] else [one AWS account (ID masked)], region #regions, #resources.len() resources, on #doc-date. Details are in #secref("sec-scope").

== Findings by severity

#context {
  let bodies = sev-levels.map(s => [
    #text(size: 20pt, weight: "bold", fill: sev-color(s))[#count(s)] #h(4pt) #text(size: 9pt)[#s] \
    #text(size: 8pt)[#fids(ordered.filter(f => f.severity == s).map(f => f.id))]
  ])
  let height = card-height(bodies, (text-width - 3 * 9pt) / 4, 8pt)
  grid(
    columns: (1fr,) * 4,
    column-gutter: 9pt,
    ..sev-levels.zip(bodies).map(((s, body)) => card(body, line: sev-color(s), fill: sev-color(s).lighten(91%), inset: 8pt, height: height)),
  )
}

== Findings by account

A finding that affects several accounts is counted in each of them. The last row counts each finding once.

#tbl([Number of findings by account and severity.], grid-table(
  (1fr, 2cm, 2cm, 2cm, 2cm, 2cm),
  ([Account], ..sev-levels.map(s => [#s]), [Total]),
  ..accounts.map(a => {
    let own = findings-of(a.code)
    ([#aid(a.code) #h(3pt) #a.name], ..sev-levels.map(s => str(own.filter(f => f.severity == s).len())), str(own.len()))
  }).flatten(),
  [*All accounts*], ..sev-levels.map(s => [*#count(s)*]), [*#findings.len()*],
))

== What to do first

#let blind = codes-of(findings.find(f => f.id == "F11"))

+ *Remove excessive access (RC1).* A user with full administrator rights (#fid("F01")) and a role that any identity in the account can use (#fid("F02")) turn one stolen credential into loss of control.
+ *Turn on detection (RC4).* In #if blind.len() > 1 [accounts] else [account] #aids(blind), nothing would raise an alert, so a break-in could go on unnoticed (#fid("F11"), #fid("F10")).
+ *Set safe defaults for storage and workloads (RC2 and RC3).* The same gaps repeat in every new bucket, disk and function until the defaults change (#fid("F03"), #fid("F09")).

The findings are listed by name in #secref("sec-overview") and dated in #secref("sec-plan").
]

// ================================================================ 3
= Findings overview <sec-overview>

== All findings, most severe first

Click an ID or a name to open the details. The key below the table explains each column.

#tbl([All findings, most severe first.], grid-table(
  // the Accounts column grows a little with the number of accounts
  (1cm, 1fr, 1.7cm + 0.25cm * calc.min(calc.max(accounts.len() - 2, 0), 5), 1.7cm, 1.2cm, 2.6cm, 1.5cm),
  pad: 3.3pt,
  equal: false,
  size: 8.8pt,
  ([ID], [Finding], [Accounts], [Severity], [Cause], [Found by], [Effort]),
  ..ordered.map(f => (
    text(weight: "bold", fid(f.id)),
    jump("f-" + f.id, f.title),
    aids(codes-of(f)),
    pill(f.severity),
    jump("rc-" + f.root_cause, f.root_cause),
    found(f.detected_by),
    f.effort,
  )).flatten(),
), split: true)

#metadata(none) <sec-severity>
#[
  #set text(size: 8pt)
  #tbl([Key to the findings table.], table(
    columns: (2.2cm, 2.8cm, 1fr),
    stroke: 0.5pt + hairline,
    inset: (x: 5pt, y: 3.4pt),
    align: left + horizon,
    fill: (x, y) => if y == 0 { head-fill },
    table.header([*Column*], [*Value*], [*Meaning*]),
    [*ID*], [F01 to F12], [A number that never changes, for use in emails and tickets.],
    [*Accounts*], [#accounts.map(a => a.code).join(", ")], [The accounts that have the issue. See #secref("sec-by-account").],
    table.cell(rowspan: 4)[*Severity*], pill("Critical"), [Can lead straight to control of the account or a large data exposure. Fix first.],
    pill("High"), [A likely path to serious damage, or damage you would not notice. Fix soon.],
    pill("Medium"), [Weakens protection. Usually another failure is needed before harm. Plan it.],
    pill("Low"), [Good practice that lowers risk slightly. Fix when convenient.],
    [*Cause*], [RC1 to RC4], [The reason shared by several findings. See #secref("sec-causes").],
    table.cell(rowspan: 3)[*Found by*], [Scan], [Reported by the automated scan and confirmed by review.],
    [Scan + manual], [The scan saw part of it. Manual review rated or completed it.],
    [Manual], [No tool reported it.],
    table.cell(rowspan: 2)[*Effort*], [Low], [A setting or a few lines of code: under one working day.],
    [Medium], [Planning, a data move or a short interruption: a few working days.],
  ))
]

#pagebreak(weak: true)

== Findings by account <sec-by-account>

The same findings, split by the account they were found in.

#for a in accounts [
  #let own = findings-of(a.code)
  #heading(level: 3)[#a.code: #a.name]#label("acct-" + a.code)
  #block(sticky: true)[Account ID #a.id, environment #a.environment, region #a.regions.join(", "). Findings: #own.len().]

  #tbl([Findings in account #a.code (#a.name).], grid-table(
    (1cm, 1fr, 1.9cm, 6.4cm),
    equal: false,
    size: 9pt,
    pad: 3.5pt,
    ([ID], [Finding], [Severity], [Affected resource]),
    ..own.map(f => (
      text(weight: "bold", fid(f.id)),
      jump("f-" + f.id, f.title),
      pill(f.severity),
      f.affected.filter(x => x.account == a.code).map(x => x.resource).join(linebreak()),
    )).flatten(),
  ), split: true)
]

== Root causes <sec-causes>

#block(sticky: true)[The issues come from four root causes. Fixing a cause once costs less than fixing each symptom.]

#for rc in data.root_causes [
  #heading(level: 3)[#rc.id. #rc.title]#label("rc-" + rc.id)
  #rc.summary

  Findings: #fids(rc.findings)
]

// ================================================================ 4
= Finding details <sec-details>

Findings are in the same order as the table in #secref("sec-overview"), most severe first. Each one has the same parts: where it was found, the problem, the evidence, the impact, the context, the fix, the check and the official references.

#let path-box(title, body, color) = block(width: 100%, height: 1.5cm, stroke: 0.9pt + color, radius: corner, inset: 7pt, fill: white)[
  #set align(left)
  #set par(leading: 0.5em)
  #text(weight: "bold", size: 7.5pt, fill: color, title) \
  #text(size: 8pt, body)
]

#let all-refs = {
  let out = ()
  for f in ordered {
    for r in f.references {
      if out.find(x => x.url == r.url) == none { out.push(r) }
    }
  }
  out
}
#let ref-no(u) = "[" + str(all-refs.position(x => x.url == u) + 1) + "]"

#for (i, f) in ordered.enumerate() [
  #if i > 0 { pagebreak(weak: true) }
  #heading(level: 2)[#f.id. #f.title]#label("f-" + f.id)

  #let codes = codes-of(f)

  #tbl([#f.id at a glance.], facts(
    pad: 4.5pt,
    [Severity], pill(f.severity),
    [Rating by the scanner], if f.prowler_severity == "not reported" [Not reported] else [#f.prowler_severity],
    [Root cause], [#jump("rc-" + f.root_cause, f.root_cause). #data.root_causes.find(r => r.id == f.root_cause).title],
    [Found by], found(f.detected_by),
    [Effort to fix], f.effort,
    [Affected accounts], aids(codes),
    [When to fix (plan item)], plan-items(f.id),
  ))

  === Where it was found

  #tbl([Accounts and resources affected by #f.id.], grid-table(
    (3.6cm, 3.2cm, 1fr),
    size: 9pt,
    ([Account], [Account ID], [Affected resource]),
    ..codes.map(c => {
      let a = accounts.find(x => x.code == c)
      f.affected.filter(x => x.account == c).map(x => ([#aid(c) #h(3pt) #a.name], a.id, x.resource))
    }).flatten(),
  ))

  === What the problem is

  #f.summary

  === Evidence

  #f.evidence

  #figure(
    kind: "diagram",
    supplement: [Figure],
    caption: flex([How #f.id turns into harm: the actor, the weakness and the result.], [How #f.id turns into harm.]),
    grid(
      columns: (1fr, 0.6cm, 1fr, 0.6cm, 1fr),
      path-box([Who or what], f.path.at(0), luma(90)),
      arrow,
      path-box([Weakness found], f.path.at(1), sev-color(f.severity)),
      arrow,
      path-box([Result], f.path.at(2), rgb("#7f1d1d")),
    ),
  )

  #let ev = evidence.at(f.id)
  #let ev-account = ev.at("account", default: codes.first())
  #figure(
    kind: "excerpt",
    supplement: [Excerpt],
    caption: flex([Evidence for #f.id from account #ev-account. #ev.source. Account and resource IDs are masked.], [Evidence for #f.id, account #ev-account.]),
    align(left, code(ev.excerpt, lang: "json")),
  )

  #note[*How to read it.* #ev.reading]

  === Impact

  #f.impact

  === Context in this lab

  #f.lab_context

  === How to fix it

  #tbl([#f.id settings: now and target.], grid-table(
    (1fr, 1fr, 1fr),
    body-fill: (x, y) => if x == 1 { rgb("#fdecec") } else if x == 2 { rgb("#e8f6ec") },
    ([Setting], [Now], [Target]),
    ..f.state.map(s => (s.item, s.now, s.target)).flatten(),
  ))

  ==== Option A1: AWS console

  #for step in f.fix.aws.console [
    + #step
  ]

  ==== Option A2: AWS CLI

  #code(f.fix.aws.cli, lang: "bash")

  #note[*Before you run it.* #f.fix.aws.note]

  ==== Option B: Terraform

  #code(f.fix.iac, lang: "hcl")

  === How to confirm the fix

  #code(f.verify.command, lang: "bash")

  *Expected result.* #f.verify.expected
  #if codes.len() > 1 [Run the command in each affected account: #aids(codes).]

  // The references and the button stay together, so a page never holds a single leftover of them.
  #block(breakable: false, width: 100%)[
    === Official references

    #for r in f.references [
      #block(sticky: true, below: 3pt)[#ref-no(r.url) #r.title]
      #url(r.url)
    ]
    #v(2pt)
    #align(right, nav-button("sec-overview", [← Back to the findings list], filled: true))
    #v(3pt)
  ]
]

// ================================================================ 5
= Remediation plan <sec-plan>

The order in which to fix the findings. Each finding number links to its fix steps.

== Timeline

#let phase-box(days, title, ids, color) = block(width: 100%, height: 2.9cm, stroke: 0.9pt + color, radius: corner, inset: 8pt, fill: color.lighten(93%))[
  #set align(left)
  #text(weight: "bold", fill: color)[#days] \
  #text(weight: "bold", size: 9pt)[#title] \
  #text(size: 8pt)[#fids(ids)]
]

#figure(
  kind: "diagram",
  supplement: [Figure],
  caption: flex([The 90 day plan. Day 0 is the day you receive this report. Dates are indicative and agreed with you.], [The 90 day plan.]),
  stack(
    spacing: 9pt,
    grid(
      columns: (1fr, 1fr, 1fr),
      gutter: 8pt,
      phase-box([Days 1 to 30], [Close the doors], ("F01", "F02", "F03", "F04", "F05", "F06", "F07", "F10", "F11", "F12"), sev-color("Critical")),
      phase-box([Days 31 to 60], [Protect data and secrets], ("F08", "F09", "F11"), sev-color("High")),
      phase-box([Days 61 to 90], [Make it last], ("F01", "F02", "F03", "F11"), rgb("#15803d")),
    ),
    block(width: 100%)[
      #line(length: 100%, stroke: 2pt + navy)
      #v(-5pt)
      #set text(size: 7.8pt, weight: "bold", fill: navy)
      #grid(columns: (1fr, 1fr, 1fr, auto), align(left)[Day 0], align(left)[Day 30], align(left)[Day 60], [Day 90])
    ],
  ),
)

#for phase in plan [
  #heading(level: 2, phase.title)#label("phase-" + phase.key)
  #block(sticky: true, phase.intro)

  #context {
    let section = counter(heading).get()
    tbl([#phase.title.], grid-table(
      (1.2cm, 1.9cm, 1fr, 2.3cm, 5cm),
      size: 9pt,
      ([No.], [Days], [Action], [Findings], [Done when]),
      ..phase.rows.enumerate().map(((i, r)) => (
        numbering("1.1.1", ..section, i + 1), r.at(0), r.at(1), fids(r.at(2)), r.at(3),
      )).flatten(),
    ))
  }
]

// ================================================================ 6
= After this report <sec-after>

== Timeline at a glance

The days are indicative. We agree the real dates for each engagement.

#let when-row(day, title, who, target) = (
  text(fill: white, weight: "bold", day),
  jump(target, title),
  who,
)

#tbl([What happens after the report is delivered.], grid-table(
  (5.8cm, 1fr, 3.4cm),
  body-fill: (x, y) => if x == 0 { navy },
  ([When], [Step], [Who]),
  ..when-row([Day 0], [Report delivery], [Reviewer], "a-delivery"),
  ..when-row([Day 1 to 7], [Walkthrough call], [Both], "a-walk"),
  ..when-row([Day 7 to 10], [Decision on each finding], [You], "a-decide"),
  ..when-row([Day 10 to 90], [Remediation], [Your team], "a-fix"),
  ..when-row([Around day 90], [Re-check and final report], [Reviewer], "a-recheck"),
  ..when-row([Within 30 days of the final report], [Access removal and data deletion], [Both], "a-offboard"),
))

#let stage(target, title, when, who, what, result) = block(breakable: false, width: 100%)[
  #heading(level: 2, title)#label(target)
  #tbl([Step: #title.], facts(
    [When], when,
    [Who], who,
    [What happens], what,
    [Result], result,
  ))
]

#stage("a-delivery", [Report delivery], [Day 0], [Reviewer], [You receive this report through the channel we agreed.], [The report in PDF.])
#stage("a-walk", [Walkthrough call], [Day 1 to 7], [Reviewer and your team], [We go through each finding and answer questions.], [A shared understanding of the risks.])
#stage("a-decide", [Decision on each finding], [Day 7 to 10], [You], [Each finding: fix now, fix later or accept. Accepted risks get an owner.], [An agreed plan with owners.])
#stage("a-fix", [Remediation], [Day 10 to 90], [Your team], [Your team applies the fixes in plan order. Questions are welcome.], [Fixed settings, checked with the commands in each finding.])
#stage("a-recheck", [Re-check and final report], [Around day 90], [Reviewer], [I check the fixes and record what is open, with new access if needed.], [The final report.])
#stage("a-offboard", [Access removal and data deletion], [Within 30 days after the final report], [You and the reviewer], [You delete the role. I test that access ended and delete your data.], [A signed deletion statement, see #secref("sec-data").])

// ================================================================ 7
= Data handling <sec-data>

This part describes what happens to your data, from the first access to the final deletion.

== Principles

- Collect only what the review needs.
- Keep the access as small and as short as possible.
- Keep the data of each client apart and encrypted.
- Delete the data after the work, and confirm the deletion in writing.

== What data is collected

=== Collected

#tbl([Data that is collected.], grid-table(
  (3.5cm, 1fr, 4.9cm),
  size: 9pt,
  ([Kind of data], [Examples], [Why it is needed]),
  [Resource inventory], [Names, types, regions, ARNs, tags], [To know and name what exists],
  [Configuration], [IAM and trust policies, bucket settings, network rules], [To judge if a setting is safe],
  [Scan output], [Result of each automated check], [The starting point of the review],
  [Review records], [Notes and screenshots taken by the reviewer], [Evidence for the findings],
  [Contacts], [Names and addresses of the people in the engagement], [To deliver the report],
))

=== Never collected

The role cannot read these, which was verified with the IAM policy simulator:

- Contents of S3 objects.
- DynamoDB items.
- Values in Secrets Manager and in the Systems Manager parameter store.
- Messages in queues.
- Code of Lambda functions.

=== Sensitive values inside configuration

Some configuration can hold sensitive values, for example Lambda environment variables. The role can read these. Such values are never copied into the report: the report names the setting and leaves the value out. Account IDs and resource IDs are masked as well.

== How the reviewer gets access

=== Read-only role

Access is given through a role in your account, not through a user, password or access key. The role can read configuration and cannot change it.

=== External ID

The reviewer issues one External ID for each client, and the role accepts requests only when that ID is given. It stops another person from getting the reviewer to use your role. It is not a password, and it is not a customer number: the reviewer keeps a separate client reference. External ID values are not printed in reports.

=== Expiry and session length

The role stops working on the expiry date, including sessions that are already open. One set of temporary credentials lasts one hour by default.

=== Record of the reviewer's activity

Requests made with the role are recorded in your CloudTrail under the role name and the session name, so you can check what was read and when.

== Where data is stored

=== One encrypted volume for each client

Each client has a separate encrypted disk image (APFS, AES-256) on a computer that also has full disk encryption (FileVault). The password of the image is kept in a password manager. The image is opened only while work is going on, and scan output is written straight into it.

=== What does not happen to the data

- It is not synced to cloud storage.
- It is not included in backups.
- It is not sent by email or chat.

=== Third parties and AI tools

Client data is not uploaded to third-party services, including AI tools, without your written consent.

== How long data is kept

All collected data is deleted within 30 days after the final report, unless we agree otherwise in writing.

== How data is deleted

=== Deletion

The encrypted image of the client is closed and deleted, and its password is removed from the password manager. Without the password, blocks that remain on the disk cannot be read.

=== What can and cannot be proven

The end of access can be tested. The deletion of every copy cannot be proven technically, so it is confirmed in a signed statement for which the reviewer is responsible.

== Ending access

=== You delete the role

Delete the CloudFormation stack, or run terraform destroy.

=== You confirm the deletion

Send a confirmation, for example a screenshot of the stack in the DELETE_COMPLETE state.

=== I test that access has ended

I try to assume the role again with the same External ID, before its expiry date, and record the refusal and the time. A refusal shows that I can no longer get in. It does not show why, because a deleted role and a changed trust policy give the same answer, which is why your confirmation also matters.

=== I delete the data and send the statement

#block(width: 100%, stroke: 0.9pt + navy, radius: corner, inset: 12pt, breakable: false)[
  *Data deletion statement*

  Client: #box(width: 7cm, line(length: 100%, stroke: 0.5pt)) \
  Engagement: #box(width: 6.2cm, line(length: 100%, stroke: 0.5pt))

  On the date below, I deleted all data collected from the client during this engagement, including scan output, screenshots and notes. Retained: nothing, or the final report only.

  #v(4pt)
  Date: #box(width: 3.5cm, line(length: 100%, stroke: 0.5pt)) #h(1cm) Name and signature: #box(width: 4.5cm, line(length: 100%, stroke: 0.5pt))
]

== Stricter requirements

If your data must not leave your account, the scan can run inside it and write its results to an S3 bucket that you own and delete. This needs extra permissions and setup, agreed in advance.

// ================================================================ 8
= Scope and assessed resources <sec-scope>

== Accounts reviewed

#tbl([Accounts in this review.], grid-table(
  (1.6cm, 1fr, 3.4cm, 2.8cm, 3cm),
  ([Code], [Name], [Account ID], [Environment], [Regions]),
  ..accounts.map(a => (aid(a.code), a.name, a.id, a.environment, a.regions.join(", "))).flatten(),
))

#tbl([How the accounts were reviewed.], facts(
  [Access], data.scope.access,
  [Review date], doc-date,
))

== Resources assessed

#tbl([Resources assessed, by account.], grid-table(
  (1.6cm, 3.7cm, 2.6cm, 1fr, 2.2cm),
  size: 8pt,
  ([Account], [Resource], [Type], [What it is], [Findings]),
  ..accounts.map(a => resources.filter(r => r.account == a.code)).flatten().map(r => (
    aid(r.account), r.name, r.type, r.role, fids(r.findings),
  )).flatten(),
), split: true)

== Architecture of the lab

#let tile(title, body) = [
  #text(weight: "bold", size: 8.5pt, fill: navy, title) \
  #text(size: 7.8pt, body)
]

#figure(
  kind: "diagram",
  supplement: [Figure],
  caption: flex([Lab resources in account A1. A red border marks a group with at least one finding.], [Lab resources in account A1.]),
  block(width: 100%, stroke: 0.9pt + navy, radius: corner, inset: 10pt)[
    #set align(left)
    #text(size: 8.5pt, weight: "bold", fill: navy)[Account A1, region us-east-1]
    #v(2pt)
    #context {
      let tiles = (
        tile([IAM], [User with full rights \ Role trusting the account \ Lambda role \ Default password policy]),
        tile([S3], [Data bucket without protection \ Log bucket, protected]),
        tile([Lambda], [Function with a password in its configuration]),
        tile([Isolated VPC, no internet gateway], [Security group open on port 22 \ EC2 instance allowing IMDSv1 \ Unencrypted disk]),
        tile([CloudTrail], [One region, no log validation, writes to the log bucket]),
        tile([Detection services], [GuardDuty, Security Hub CSPM and AWS Config are off]),
      )
      let height = card-height(tiles, (text-width - 2 * 10pt - 2 * 8pt) / 3, 7pt)
      grid(
        columns: (1fr, 1fr, 1fr),
        gutter: 8pt,
        ..tiles.map(body => card(body, line: sev-color("High"), height: height)),
      )
    }
  ],
)

== Out of scope

#for item in data.scope.not_covered [
  - #item
]

== Scan results excluded from this report

#for item in data.scope.scan_noise_excluded [
  - #item
]

#data.scope.access_analyzer_note

== How accounts are reported

- There is one report for the engagement, not one for each account, so a weakness is described once and its causes can be seen across accounts.
- Each account has a short code. The findings table, each finding and the scope use it.
- The findings are also listed account by account in #secref("sec-by-account").
- A finding that affects several accounts is rated for the most serious case.
- Each account gets the same read-only role. CloudFormation StackSets can deploy it to the member accounts of an organization; the management account needs its own stack.
- Separate reports are made only when the readers of one account must not see the results of another.

// ================================================================ 9
= Assessment method <sec-method>

== How the reviewer reaches the account

#let step-box(n, title, body) = [
  #text(weight: "bold", size: 8.5pt, fill: navy)[#n. #title] \
  #text(size: 7.8pt, body)
]

#figure(
  kind: "diagram",
  supplement: [Figure],
  caption: flex([Access flow. No password or access key of the account owner is shared.], [Access flow.]),
  context {
    let steps = (
      step-box(1, [Reviewer], [Signs in with the reviewer's own identity]),
      step-box(2, [Assume the role], [Sends the role name and the External ID to AWS STS]),
      step-box(3, [Temporary access], [Receives read-only credentials that expire]),
      step-box(4, [Scan and review], [Results stay on the encrypted volume of this client]),
    )
    let height = card-height(steps, (text-width - 3 * 0.5cm) / 4, 7pt)
    let cards = steps.map(s => card(s, height: height))
    grid(
      columns: (1fr, 0.5cm, 1fr, 0.5cm, 1fr, 0.5cm, 1fr),
      align: center + horizon,
      cards.at(0), arrow, cards.at(1), arrow, cards.at(2), arrow, cards.at(3),
    )
  },
)

== Steps

=== Access

The account owner creates a read-only role with the SecurityAudit and ViewOnlyAccess policies. It names the reviewer, requires an External ID and expires on a set date. Its permissions were checked with the IAM policy simulator: the tested actions that read data in S3, DynamoDB, secrets, parameters, keys and queues were denied, and so were the tested actions that change resources.

=== Automated scan

#if many [In account A1, Prowler] else [Prowler] ran #data.scope.scan_totals.checks_run checks and produced #data.scope.scan_totals.results results: #data.scope.scan_totals.fail failed, #data.scope.scan_totals.pass passed and #data.scope.scan_totals.manual need a manual check. A failed result is not yet a finding.

=== External access analysis

The account owner enabled IAM Access Analyzer, and its findings were read.

=== Manual review

Each failed result that concerns a resource in scope was checked against the configuration. The configuration was also read for problems that no check reports.

=== Rating

Each issue was given a severity for a real account, after considering what limits the risk in this environment. The levels are defined in #jump("sec-severity", [the findings overview]).

=== Grouping and planning

Issues were grouped into root causes and placed in a 30, 60 and 90 day plan.

== What the scan found and what it did not

#let by(d) = findings.filter(f => f.detected_by == d).map(f => f.id)
The automated scan alone reported #by("prowler").len() of the issues. #by("prowler+manual").len() needed manual review to rate or to complete them (#fids(by("prowler+manual"))). #by("manual").len() was found only by manual review (#fids(by("manual"))): neither the scanner nor IAM Access Analyzer reports it. This is why a scan on its own is not a review.

== Limitations

- The review shows the state of the account on the review date.
- Only one region was scanned, so a check that needs all regions can pass when it should not. Finding #fid("F10") is an example.
- The role cannot read function code, so secrets written in code are not detected.
- This is a configuration review, not a penetration test.

// ================================================================ 10
= Tools used <sec-tools>

#for t in data.scope.tools [
  #heading(level: 2)[#t.name]
  #tbl([Tool: #t.name.], facts(
    [Version], t.version,
    [Purpose], t.purpose,
    [How it was used], t.how,
  ))
  Documentation: #t.reference.title
  #url(t.reference.url)
]

// ================================================================ 11
= Glossary <sec-glossary>

#for g in glossary [
  #heading(level: 2, g.group)
  #tbl([Glossary: #g.group.], grid-table(
    (4.6cm, 1fr),
    size: 9pt,
    pad: 4pt,
    ([Term], [Meaning]),
    ..g.terms.map(t => (text(weight: "bold", t.term), t.meaning)).flatten(),
  ), split: true)
]

// ================================================================ 12
= Official references <sec-refs>

Copy an address and paste it into your browser. The number in brackets is the one used in the finding details.

#for (i, r) in all-refs.enumerate() [
  #block(sticky: true, above: 10pt, below: 3pt)[[#(i + 1)] #r.title #h(1fr) #text(size: 8pt, fill: muted)[Used by #fids(ordered.filter(f => f.references.any(x => x.url == r.url)).map(f => f.id))]]
  #url(r.url)
]
