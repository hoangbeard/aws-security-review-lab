// Source of watermark.png. The watermark is an image so that its letters never end up inside
// text that a reader copies from the report, such as a web address or a command.
// Rebuild: typst compile --format png --ppi 110 report/watermark.typ report/watermark.png
#set page(paper: "a4", margin: 0pt, fill: none)
#set text(font: "Helvetica Neue")
#align(center + horizon, rotate(-48deg, text(size: 40pt, weight: "bold", fill: rgb(31, 42, 68, 16))[SAMPLE · LAB ENVIRONMENT]))
