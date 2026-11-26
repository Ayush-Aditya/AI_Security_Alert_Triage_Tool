"""
Generates the B.Tech Minor Project Report as a Word document.
Follows the BIT Mesra template: Times New Roman, A4, 2.54cm margins, 1.5 line spacing.

Usage:  python scripts/generate_report.py
Output: AI_Security_Alert_Triage_Report.docx
"""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from docx import Document
from docx.shared import Pt, Inches, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ROW_HEIGHT_RULE
from docx.enum.section import WD_SECTION
from docx.oxml.ns import qn, nsdecls
from docx.oxml import OxmlElement, parse_xml

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHORS = (
    ("Ayush Aditya", "BTECH/10155/23"),
    ("Aaditya Balraj", "BTECH/10137/23"),
)
NAVY = "1F3A5F"
BLUE = "2E5D7B"
LIGHT_GREEN = "E2F0D9"
GREEN = "548235"
PALE_BLUE = "F2F6FA"

# ── Load metrics ─────────────────────────────────────────────────────────
with open(os.path.join(BASE_DIR, "results", "metrics.json"), "r") as f:
    METRICS = json.load(f)
with open(os.path.join(BASE_DIR, "data", "dataset_summary.json"), "r") as f:
    DATASET = json.load(f)


# ── Helpers ──────────────────────────────────────────────────────────────
def set_cell_shading(cell, color):
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)

def set_cell_border(cell, **kwargs):
    tc_pr = cell._tc.get_or_add_tcPr()
    borders = tc_pr.first_child_found_in("w:tcBorders")
    if borders is None:
        borders = OxmlElement("w:tcBorders")
        tc_pr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        if edge in kwargs:
            tag = f"w:{edge}"
            element = borders.find(qn(tag))
            if element is None:
                element = OxmlElement(tag)
                borders.append(element)
            for key, value in kwargs[edge].items():
                element.set(qn(f"w:{key}"), str(value))

def keep_row_together(row):
    properties = row._tr.get_or_add_trPr()
    properties.append(OxmlElement("w:cantSplit"))

def add_styled_table(doc, headers, rows, col_widths=None):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"
    table.autofit = False
    tablePr = table._tbl.tblPr
    tableBorders = tablePr.first_child_found_in("w:tblBorders")
    if tableBorders is None:
        tableBorders = OxmlElement("w:tblBorders")
        tablePr.append(tableBorders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        border = OxmlElement(f"w:{edge}")
        border.set(qn("w:val"), "single")
        border.set(qn("w:sz"), "4")
        border.set(qn("w:color"), "C7D2DD")
        tableBorders.append(border)
    # Header row
    for i, h in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = h
        set_cell_shading(cell, NAVY)
        set_cell_border(cell, bottom={"val": "single", "sz": "8", "color": GREEN})
        for p in cell.paragraphs:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(2)
            for run in p.runs:
                run.bold = True
                run.font.size = Pt(10)
                run.font.name = "Times New Roman"
                run.font.color.rgb = RGBColor(255, 255, 255)
        keep_row_together(table.rows[0])
    # Data rows
    for r_idx, row in enumerate(rows):
        keep_row_together(table.rows[r_idx + 1])
        for c_idx, val in enumerate(row):
            cell = table.rows[r_idx + 1].cells[c_idx]
            cell.text = str(val)
            if r_idx % 2 == 1:
                set_cell_shading(cell, PALE_BLUE)
            for p in cell.paragraphs:
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT if c_idx == 0 else WD_ALIGN_PARAGRAPH.CENTER
                p.paragraph_format.space_after = Pt(1)
                for run in p.runs:
                    run.font.size = Pt(10)
                    run.font.name = "Times New Roman"
    if col_widths:
        for i, w in enumerate(col_widths):
            for row in table.rows:
                row.cells[i].width = Inches(w)
    return table

def add_body(doc, text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.5
    run = p.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    return p

def add_chapter_title(doc, text, page_break=True):
    if page_break:
        doc.add_page_break()
    p = doc.add_paragraph()
    p.style = "Heading 1"
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(24)
    p.paragraph_format.space_after = Pt(18)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.bold = True
    run.italic = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(18)
    run.font.color.rgb = RGBColor.from_string(NAVY)
    set_paragraph_bottom_border(p, GREEN)

def set_paragraph_bottom_border(paragraph, color):
    p_pr = paragraph._p.get_or_add_pPr()
    p_bdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "10")
    bottom.set(qn("w:space"), "5")
    bottom.set(qn("w:color"), color)
    p_bdr.append(bottom)
    p_pr.append(p_bdr)

def add_section_heading(doc, text, page_break=True):
    if page_break:
        doc.add_page_break()
    p = doc.add_paragraph()
    p.style = "Heading 2"
    p.paragraph_format.space_before = Pt(18)
    p.paragraph_format.space_after = Pt(10)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.bold = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(16)
    run.font.color.rgb = RGBColor.from_string(BLUE)
    set_paragraph_bottom_border(p, LIGHT_GREEN)

def add_subsection_heading(doc, text):
    p = doc.add_paragraph()
    p.style = "Heading 3"
    p.paragraph_format.space_before = Pt(14)
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.bold = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(14)
    run.font.color.rgb = RGBColor.from_string(BLUE)

def add_figure(doc, img_path, caption, fig_num):
    if os.path.exists(img_path):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run()
        run.add_picture(img_path, width=Inches(5.5))
        cap = doc.add_paragraph()
        cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_after = Pt(12)
        run = cap.add_run(f"Figure {fig_num}: {caption}")
        run.italic = True
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor.from_string(NAVY)
    else:
        add_body(doc, f"[Figure {fig_num}: {caption} — file not found at {img_path}]")

def add_equation(doc, text, eq_num):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(8)
    run = p.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    run.italic = True
    tab_run = p.add_run(f"    ({eq_num})")
    tab_run.font.name = "Times New Roman"
    tab_run.font.size = Pt(12)

def add_table_caption(doc, text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(8)
    run = p.add_run(text)
    run.italic = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    run.font.color.rgb = RGBColor.from_string(NAVY)

def add_author_block(doc, alignment=WD_ALIGN_PARAGRAPH.CENTER, bold=False):
    for name, roll in AUTHORS:
        p = doc.add_paragraph()
        p.alignment = alignment
        p.paragraph_format.space_after = Pt(2)
        run = p.add_run(f"{name}  |  {roll}")
        run.font.name = "Times New Roman"
        run.font.size = Pt(14)
        run.bold = bold
        if bold:
            run.font.color.rgb = RGBColor.from_string(NAVY)

def add_cover_banner(doc):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    cell = table.cell(0, 0)
    cell.width = Inches(6.1)
    set_cell_shading(cell, LIGHT_GREEN)
    set_cell_margins(cell, top=300, start=260, bottom=300, end=260)
    set_cell_border(
        cell,
        top={"val": "single", "sz": "10", "color": GREEN},
        bottom={"val": "single", "sz": "10", "color": GREEN},
        left={"val": "single", "sz": "10", "color": GREEN},
        right={"val": "single", "sz": "10", "color": GREEN},
    )
    cell.text = ""
    for text, size, bold, color in (
        ("MINOR PROJECT REPORT", 14, True, GREEN),
        ("AI-Powered Security Alert Triage Tool", 18, True, NAVY),
        ("Semantic Clustering and OWASP Playbook Mapping", 16, True, NAVY),
        ("Using Sentence-Transformer Embeddings", 14, False, NAVY),
    ):
        p = cell.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(6)
        run = p.add_run(text)
        run.font.name = "Times New Roman"
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = RGBColor.from_string(color)

def set_cell_margins(cell, top=90, start=90, bottom=90, end=90):
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    margins = tc_pr.first_child_found_in("w:tcMar")
    if margins is None:
        margins = OxmlElement("w:tcMar")
        tc_pr.append(margins)
    for side, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = margins.find(qn(f"w:{side}"))
        if node is None:
            node = OxmlElement(f"w:{side}")
            margins.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")

def add_algorithm(doc, title, steps):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(10)
    run = p.add_run(title)
    run.bold = True
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)
    for i, step in enumerate(steps, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.5)
        p.paragraph_format.space_after = Pt(2)
        run = p.add_run(f"{i}. {step}")
        run.font.name = "Times New Roman"
        run.font.size = Pt(11)
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(10)

def centered_text(doc, text, size=12, bold=False, italic=False):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    return p

def add_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run()
    begin = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="begin"/>')
    instruction = parse_xml(f'<w:instrText {nsdecls("w")} xml:space="preserve"> PAGE </w:instrText>')
    separate = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="separate"/>')
    result = parse_xml(f'<w:t {nsdecls("w")}>1</w:t>')
    end = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="end"/>')
    run._r.extend([begin, instruction, separate, result, end])
    run.font.name = "Times New Roman"
    run.font.size = Pt(10)

def set_page_number_format(section, fmt, start):
    page_numbering = section._sectPr.find(qn("w:pgNumType"))
    if page_numbering is None:
        page_numbering = parse_xml(f'<w:pgNumType {nsdecls("w")}/>')
        columns = section._sectPr.find(qn("w:cols"))
        insert_at = list(section._sectPr).index(columns) if columns is not None else len(section._sectPr)
        section._sectPr.insert(insert_at, page_numbering)
    page_numbering.set(qn("w:fmt"), fmt)
    page_numbering.set(qn("w:start"), str(start))

def add_contents_page(doc):
    doc.add_page_break()
    centered_text(doc, "CONTENTS", 16, bold=True)
    paragraph = doc.add_paragraph()
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), 'TOC \\o "1-3" \\h \\z \\u')
    entries = [
        "Chapter 1: Introduction",
        "  1.1 Overview of Application Security and DevSecOps Pipelines",
        "  1.2 Problem Statement",
        "  1.3 Motivation and Objectives",
        "  1.4 Scope and Contributions",
        "  1.5 Organization of the Report",
        "Chapter 2: Literature Review",
        "  2.1 Rule-Based Triage and Static Deduplication",
        "  2.2 Lexical Representations and Transformer Embeddings",
        "  2.3 Clustering in Security Alert Analysis",
        "  2.4 Vulnerability Mapping",
        "  2.5 Comparative Summary and Research Scope",
        "Chapter 3: Methodology",
        "  3.1 System Architecture",
        "  3.2 Database Schema",
        "  3.3 Data Flow Diagram",
        "  3.4 Dataset Construction",
        "  3.5 Mathematical Formulation",
        "  3.6 Algorithmic Workflow",
        "  3.7 Implementation Stack",
        "  3.8 Security, Privacy, and Operational Boundaries",
        "Chapter 4: Experimental Results and Discussion",
        "  4.1 Experimental Setup",
        "  4.2 Clustering Evaluation",
        "  4.3 OWASP Classification",
        "  4.4 Confusion Matrix Analysis",
        "  4.5 Baseline Comparison",
        "  4.6 Serialization Ablation",
        "  4.7 Threshold Sensitivity",
        "  4.8 Prototype Walkthrough",
        "  4.9 Latency and Throughput",
        "Chapter 5: Conclusion and Future Scope",
        "  5.1 Summary",
        "  5.2 Limitations",
        "  5.3 Future Scope",
        "References",
    ]
    for entry in entries:
        run = OxmlElement("w:r")
        text = OxmlElement("w:t")
        text.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
        text.text = entry
        run.append(text)
        run.append(OxmlElement("w:br"))
        field.append(run)
    paragraph._p.append(field)
    update_fields = parse_xml(f'<w:updateFields {nsdecls("w")} w:val="true"/>')
    doc.settings._element.append(update_fields)

def add_front_matter_list(doc, title, entries):
    doc.add_page_break()
    centered_text(doc, title, 16, bold=True)
    for entry in entries:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(8)
        run = p.add_run(entry)
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)


# ═════════════════════════════════════════════════════════════════════════
# BUILD DOCUMENT
# ═════════════════════════════════════════════════════════════════════════
def build_report():
    doc = Document()

    # ── Page setup ───────────────────────────────────────────────────────
    for section in doc.sections:
        section.page_width = Cm(21)
        section.page_height = Cm(29.7)
        section.top_margin = Cm(2.54)
        section.bottom_margin = Cm(2.54)
        section.left_margin = Cm(2.54)
        section.right_margin = Cm(2.54)
    doc.sections[0].different_first_page_header_footer = True
    set_page_number_format(doc.sections[0], "lowerRoman", 1)
    add_page_number(doc.sections[0].footer.paragraphs[0])

    # ── Default font ─────────────────────────────────────────────────────
    style = doc.styles["Normal"]
    font = style.font
    font.name = "Times New Roman"
    font.size = Pt(12)
    style.paragraph_format.line_spacing = 1.5
    style.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    # ═════════════════════════════════════════════════════════════════════
    # FRONT MATTER
    # ═════════════════════════════════════════════════════════════════════

    # ── Cover Page ───────────────────────────────────────────────────────
    for _ in range(3):
        doc.add_paragraph()
    add_cover_banner(doc)
    doc.add_paragraph()
    centered_text(doc, "A Report", 14)
    centered_text(doc, "Submitted in partial fulfilment of the requirements for the", 12)
    centered_text(doc, "award of the Degree of", 12)
    centered_text(doc, "Bachelor of Technology", 14, bold=True)
    centered_text(doc, "in", 12)
    centered_text(doc, "Computer Science and Engineering", 14, bold=True)
    centered_text(doc, "By", 12)
    doc.add_paragraph()
    add_author_block(doc, bold=True)
    doc.add_paragraph()
    doc.add_paragraph()
    centered_text(doc, "Birla Institute of Technology, Mesra", 14, bold=True)
    centered_text(doc, "Ranchi, Jharkhand-835215", 12)
    centered_text(doc, "November 2026", 12)

    # ── Approval of the Guide ────────────────────────────────────────────
    doc.add_page_break()
    doc.add_paragraph()
    centered_text(doc, "APPROVAL OF THE GUIDE", 16, bold=True)
    doc.add_paragraph()
    add_body(doc, 'Recommended that the B. Tech. Minor Project titled "AI-Powered Security Alert Triage Tool: Semantic Clustering and OWASP Playbook Mapping Using Sentence-Transformer Embeddings" submitted by Ayush Aditya (BTECH/10155/23) and Aaditya Balraj (BTECH/10137/23) is approved for submission. This report is submitted in partial fulfilment of the requirements for the degree of Bachelor of Technology in Computer Science and Engineering. To the best of my knowledge, the work represents the students\' project and the content does not form the basis for the award of a previous degree to anyone else.')
    for _ in range(6):
        doc.add_paragraph()
    add_body(doc, "Date: _______________")
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run("________________________________\n(Name of the Guide)\n\n(Designation of the Guide)\n\nDepartment of Computer Science and Engineering\nBirla Institute of Technology, Mesra")
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)

    # ── Declaration Certificate ──────────────────────────────────────────
    doc.add_page_break()
    doc.add_paragraph()
    centered_text(doc, "DECLARATION CERTIFICATE", 16, bold=True)
    doc.add_paragraph()
    add_body(doc, "We certify that")
    declarations = [
        "The work contained in the report is original and has been carried out by us under the general supervision of our project guide.",
        "The work has not been submitted to any other Institute for any other degree or diploma.",
        "We have followed the guidelines provided by the Institute in writing the report.",
        "We have conformed to the norms and guidelines given in the Ethical Code of Conduct of the Institute.",
        "Whenever we have used materials (data, theoretical analysis, and text) from other sources, we have given due credit by citing them in the text and listing their details in the references.",
        "Whenever we have quoted written materials from other sources, we have used quotation marks and given due credit by citing the sources and providing their details in the references.",
    ]
    for i, d in enumerate(declarations):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.5)
        p.paragraph_format.space_after = Pt(4)
        run = p.add_run(f"{chr(97+i)}) {d}")
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
    for _ in range(4):
        doc.add_paragraph()
    add_body(doc, "Date: _______________")
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run("Ayush Aditya\nBTECH/10155/23\n\nAaditya Balraj\nBTECH/10137/23\n\nDepartment of Computer Science and Engineering\nBirla Institute of Technology, Mesra")
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)

    # ── Certificate of Approval ──────────────────────────────────────────
    doc.add_page_break()
    centered_text(doc, "CERTIFICATE OF APPROVAL", 16, bold=True)
    doc.add_paragraph()
    add_body(doc, 'This is to certify that the work embodied in this Minor Project Report entitled "AI-Powered Security Alert Triage Tool: Semantic Clustering and OWASP Playbook Mapping Using Sentence-Transformer Embeddings" has been carried out by Ayush Aditya (BTECH/10155/23) and Aaditya Balraj (BTECH/10137/23). The report has been approved towards the degree of Bachelor of Technology in Computer Science and Engineering of Birla Institute of Technology, Mesra, Ranchi.')
    for _ in range(4):
        doc.add_paragraph()
    add_body(doc, "Date: _______________")
    add_body(doc, "Place: Ranchi")
    for _ in range(3):
        doc.add_paragraph()
    add_body(doc, "(Chairman)                                                              (Panel Coordinator)")
    add_body(doc, "Head of the Department                                              Examiner")
    add_body(doc, "Dept. of Comp. Sc. & Engg.                                        Dept. of Comp. Sc. & Engg.")

    # ── Abstract ─────────────────────────────────────────────────────────
    doc.add_page_break()
    centered_text(doc, "ABSTRACT", 16, bold=True)
    doc.add_paragraph()
    add_body(doc, "Application security teams must review findings from Static Application Security Testing (SAST), Dynamic Application Security Testing (DAST), and Software Composition Analysis (SCA) tools. This project presents a prototype that groups alert descriptions and maps them to OWASP remediation playbooks, with the goal of supporting—not replacing—analyst triage.")
    add_body(doc, "The system encodes alert text with all-MiniLM-L6-v2 sentence embeddings and applies agglomerative clustering with cosine distance. On a seeded synthetic dataset of 2,000 alerts, the selected distance threshold produced 270 clusters (86.5% fewer clusters than input alerts). A zero-shot category mapper achieved 69.0% accuracy and an 89.0% Top-3 hit rate on a stratified random alert-level test split; the generated benchmark and split may share template families, so these results do not establish performance on real or unseen scanner findings.")
    add_body(doc, "The prototype combines a FastAPI service, PostgreSQL persistence, and a Streamlit dashboard. Comparative experiments include keyword rules, TF-IDF classifiers, and clustering baselines. Results are reported with methodological caveats, including synthetic ground truth, a cluster-count-informed K-Means baseline, and a serialization ablation that includes the CWE label.")

    # ── Acknowledgement ──────────────────────────────────────────────────
    doc.add_page_break()
    centered_text(doc, "ACKNOWLEDGEMENT", 16, bold=True)
    doc.add_paragraph()
    add_body(doc, "We express our sincere gratitude to our project guide for the guidance, encouragement, and constructive feedback provided throughout this minor project. Their advice helped us shape the problem, refine the implementation, and interpret the experimental results with appropriate care.")
    add_body(doc, "We are grateful to the Head of the Department of Computer Science and Engineering, Birla Institute of Technology, Mesra, for the academic environment and facilities that supported this work. We also thank the faculty members whose teaching in natural language processing, software engineering, and cybersecurity provided a foundation for the project.")
    add_body(doc, "We acknowledge the open-source communities behind Sentence Transformers, scikit-learn, FastAPI, Streamlit, and the Python ecosystem, together with the OWASP and MITRE communities that publish security taxonomies and guidance. Their software and documentation supported implementation and evaluation.")
    add_body(doc, "Finally, we thank our families and friends for their patience and support during the development of this project.")
    for _ in range(3):
        doc.add_paragraph()
    add_body(doc, "Date: _______________")
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run("Ayush Aditya  |  BTECH/10155/23\nAaditya Balraj  |  BTECH/10137/23")
    run.font.name = "Times New Roman"
    run.font.size = Pt(12)

    add_contents_page(doc)
    add_front_matter_list(doc, "LIST OF FIGURES", [
        "Figure 3.1  System Architecture",
        "Figure 3.2  Entity-Relationship Diagram",
        "Figure 3.3  Level-1 Data Flow Diagram",
        "Figure 3.4  Synthetic Benchmark Composition",
        "Figure 4.1  Confusion Matrix for the Proposed Semantic Classifier",
        "Figure 4.2  OWASP Classification Baseline Comparison",
        "Figure 4.3  Distance Threshold Sensitivity",
        "Figure 4.4  Batch Processing Throughput and Latency",
    ])
    add_front_matter_list(doc, "LIST OF TABLES", [
        "Table 2.1  Comparative Summary of Alert Triage Approaches",
        "Table 3.1  Benchmark Dataset Characteristics",
        "Table 3.2  Implementation Technology Stack",
        "Table 4.1  Alert Deduplication and Clustering Benchmark Results",
        "Table 4.2  OWASP Classification Benchmark Results",
        "Table 4.3  Ablation Study Results",
        "Table 4.4  Batch Processing Throughput Benchmarks",
    ])
    body_section = doc.add_section(WD_SECTION.NEW_PAGE)
    body_section.footer.is_linked_to_previous = False
    set_page_number_format(body_section, "decimal", 1)
    add_page_number(body_section.footer.paragraphs[0])

    # ═════════════════════════════════════════════════════════════════════
    # CHAPTER 1: INTRODUCTION
    # ═════════════════════════════════════════════════════════════════════
    add_chapter_title(doc, "Chapter 1: Introduction", page_break=False)

    add_section_heading(doc, "1.1 Overview of Application Security and DevSecOps Pipelines", page_break=False)
    add_body(doc, "The modern software development lifecycle increasingly integrates security activities into continuous integration and continuous deployment (CI/CD) pipelines. Static Application Security Testing (SAST) tools analyze source code without executing it; Dynamic Application Security Testing (DAST) tools test running applications; and Software Composition Analysis (SCA) tools inspect dependencies and related artifacts for known risks. Secure software development guidance recommends integrating such practices throughout development rather than treating security as a final-stage activity [1], [2].")
    add_body(doc, "Findings from different scanners may use different schemas, identifiers, severity scales, and wording. The Static Analysis Results Interchange Format (SARIF) is one standard for exchanging static-analysis results, while scanner-specific JSON formats remain common [3]. Normalizing heterogeneous inputs is therefore a prerequisite for meaningful cross-scanner analysis.")
    add_body(doc, "A single weakness may appear at several points in a codebase or be reported by multiple tools, yet the alerts can differ in source file, endpoint, dependency, and evidence. Triage therefore needs more than a global text-similarity score: analysts must retain provenance and inspect the underlying evidence before merging records. In this project, clustering is a navigation aid that reduces the number of groups an analyst opens; the original alert records remain the evidence of record.")
    add_body(doc, "The project treats the triage problem as two connected but distinct tasks. Clustering operates on relationships among alerts in the current batch, whereas OWASP mapping compares each alert with a fixed set of category descriptions. A cluster can contain mixed predictions, and the persisted cluster category is selected by majority vote. Keeping these operations separate helps distinguish grouping quality from category-mapping quality during evaluation.")

    add_section_heading(doc, "1.2 Problem Statement: Alert Fatigue Across SAST, DAST, and SCA Tools")
    add_body(doc, "Application security teams must review findings from multiple scanners, validate whether findings refer to the same underlying issue, prioritize risk, and route remediation work. Repeated or overlapping findings can increase review effort, while inconsistent schemas and descriptions make cross-scanner comparison difficult. This project studies automated grouping and playbook recommendation as decision-support tasks; it does not assume that every alert is a duplicate or that clustering can replace analyst validation.")
    add_body(doc, "Exact rule or identifier matching is straightforward and interpretable, but it can miss related findings when scanners use different identifiers or wording. Conversely, grouping only by a shared CWE can merge alerts that have different affected components or remediation contexts. These trade-offs motivate evaluating semantic similarity alongside identifier-based grouping rather than treating any single deduplication rule as universally correct.")
    add_body(doc, "The engineering problem can be expressed as a constrained workflow: accept a batch of normalized alert text, derive a representation for each alert, group sufficiently similar representations, assign a useful weakness category, and return a traceable result with representative text and remediation guidance. The system should preserve each source alert, bound work per request, make the similarity threshold explicit, and expose quality measures so that operators can review the consequences of changing configuration.")
    add_body(doc, "Success is not defined by reduction alone. If every finding is merged into one cluster, the reduction is maximal but the result is useless. A useful evaluation must pair reduction with cluster agreement and separation, then report classification accuracy and retrieval coverage separately. This requirement shapes the metrics and the caution used when interpreting headline percentages in Chapter 4.")

    add_section_heading(doc, "1.3 Motivation and Objectives")
    add_body(doc, "The primary motivation for this project is to reduce the cognitive burden on security analysts by automating two key triage tasks: semantic alert deduplication and remediation playbook recommendation. By leveraging dense sentence-transformer embeddings that capture the meaning of alert text rather than surface keywords, the system can identify and merge semantically equivalent alerts across heterogeneous scanner outputs.")
    add_body(doc, "The specific objectives of this project are:")
    objectives = [
        "To design and implement an NLP pipeline that encodes raw security alert text into dense semantic vector representations using the all-MiniLM-L6-v2 sentence-transformer model.",
        "To apply agglomerative clustering with cosine distance to group semantically similar alerts, achieving measurable alert fatigue reduction while preserving distinct vulnerability signals.",
        "To develop a zero-shot OWASP Top 10 playbook mapping module that retrieves relevant remediation guidance for each alert cluster without requiring labeled training data.",
        "To build a prototype REST API and interactive dashboard for demonstrating the end-to-end triage workflow.",
    ]
    for i, obj in enumerate(objectives, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.5)
        run = p.add_run(f"{i}. {obj}")
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
    add_body(doc, "These objectives translate into observable acceptance criteria: an alert batch can pass through the pipeline without manual per-record processing; the output retains an alert-to-cluster relationship; the mapped category resolves to a stored playbook; and the benchmark script emits reproducible comparative metrics. The evaluation is intended to characterize a prototype on a controlled corpus, not to certify a reduction in analyst hours or a production service-level objective.")
    add_body(doc, "The primary design choice is to use a pretrained sentence encoder without fine-tuning. This avoids dependence on a project-specific labeled training corpus and makes the category mapper zero-shot with respect to the benchmark labels. It does not mean that the system has no prior knowledge: the encoder and category descriptions were trained or authored elsewhere, and the performance depends on their coverage and wording.")

    add_section_heading(doc, "1.4 Scope and Contributions of the Work")
    add_body(doc, "This project contributes (1) a reproducible, template-generated benchmark of 2,000 alerts spanning 10 OWASP categories, 39 CWE identifiers, and three scanner classes; (2) an evaluation comparing semantic grouping and mapping with identifier, lexical, and supervised baselines; and (3) a working prototype comprising a FastAPI backend, PostgreSQL persistence layer, and Streamlit dashboard. Because the benchmark is synthetic, its results are evidence about this controlled dataset, not a substitute for testing on independently collected scanner output.")
    add_body(doc, "The scope is limited to text-based alert triage; the system does not analyze source code or perform vulnerability verification. Integration with live CI/CD pipelines and analyst feedback loops are identified as future work.")
    add_body(doc, "Included in scope are text embedding, threshold-based hierarchical clustering, rule-based severity assignment, semantic OWASP category assignment, persistence of alerts and clusters, batch-oriented API routes, and an analyst-facing demonstration dashboard. The benchmark includes controlled scanner-type labels and CWE/OWASP reference labels generated from templates. It is designed to exercise the implemented pipeline consistently.")
    add_body(doc, "Excluded are source-code tracing, exploit validation, CVSS recalculation, automatic patch generation, scanner-authentic file ingestion across every vendor schema, and confirmation that a finding is a true positive. The dashboard's Top-3 evaluation metric is computed offline; it should not be confused with the API's persisted top-category assignment. These boundaries prevent the prototype from being presented as an autonomous security decision-maker.")

    add_section_heading(doc, "1.5 Organization of the Report")
    add_body(doc, "The remainder of this report is organized as follows. Chapter 2 reviews text representations, clustering, and vulnerability taxonomies. Chapter 3 describes the system design, dataset, mathematical formulation, algorithms, and implementation. Chapter 4 reports benchmark results and their limitations. Chapter 5 summarizes the work and identifies future directions.")
    add_body(doc, "Chapter 1 establishes the motivation, research question, objectives, and scope. Chapter 2 compares deterministic matching, lexical features, transformer embeddings, clustering, and vulnerability taxonomies, then states the project-specific gap without claiming novelty for the underlying algorithms. Chapter 3 describes the API-to-database processing path, data model, benchmark generation, similarity mathematics, algorithms, implementation stack, and operating boundaries.")
    add_body(doc, "Chapter 4 documents the experiment design and presents clustering, classification, ablation, threshold, and batch-processing results with their limitations. Chapter 5 summarizes what was built, identifies threats that limit the conclusions, and proposes a staged research and engineering roadmap. The references give the source material cited in the text; the dataset and scripts in the repository provide the reproducible implementation artifacts.")

    # ═════════════════════════════════════════════════════════════════════
    # CHAPTER 2: LITERATURE REVIEW
    # ═════════════════════════════════════════════════════════════════════
    add_chapter_title(doc, "Chapter 2: Literature Review")

    add_section_heading(doc, "2.1 Rule-Based SIEM/SOAR Triage and Static Deduplication", page_break=False)
    add_body(doc, "Security incident-response guidance emphasizes repeatable handling processes and coordination [5]. In application-security triage, exact rule identifiers, CVE identifiers, or CWE identifiers can support deterministic grouping. Such keys are useful when present and consistent, but they do not capture paraphrases or guarantee that two findings with the same weakness identifier have the same affected component or remediation context.")
    add_body(doc, "A complementary semantic approach compares descriptions in a vector space. It may identify paraphrases missed by exact matching, but it introduces threshold choices and can over-merge findings that are related in wording but distinct in operational context. The two approaches should therefore be evaluated as alternatives with different error modes.")
    add_body(doc, "A rule-based pipeline typically consists of source-specific parsing, field normalization, correlation keys, analyst queues, and response playbooks. Its strengths are auditability and predictable behavior: a reviewer can see which key caused a match. Its weakness is maintenance across changing tool formats and identifiers. Exact matching also tends to stop at the scanner boundary unless an organization maintains a reliable crosswalk between products.")
    add_body(doc, "The prototype retains a place for deterministic identifiers in the evaluation but does not treat them as a universal duplicate key. The exact CWE experiment shows the danger: only 39 clusters are produced for 2,000 alerts because many unrelated records share one CWE. A robust operational system would use identifiers as evidence or candidate-generation filters, then require additional context such as component, location, endpoint, version, and scanner provenance before automatically merging findings.")

    add_section_heading(doc, "2.2 Lexical Representations vs. Dense Transformer Embeddings")
    add_body(doc, "Text representation is foundational to any NLP-based alert analysis system. The two dominant paradigms are sparse lexical representations and dense neural embeddings.")
    add_body(doc, "Sparse representations such as Term Frequency-Inverse Document Frequency (TF-IDF) represent documents using vocabulary terms weighted by their frequency statistics [6]. They are efficient and interpretable, but lexical overlap may be weak when the same issue is described with different words. Dense transformer-based embeddings represent text as continuous vectors. BERT introduced bidirectional transformer pre-training [7], and Sentence-BERT adapted transformer encoders for efficient sentence-level similarity comparisons [8].")
    add_body(doc, "The MiniLM family uses self-attention distillation to produce compact transformer models [9]. This project uses the all-MiniLM-L6-v2 sentence-transformer, which returns 384-dimensional embeddings. A compact representation is practical for CPU experiments, although actual latency depends on hardware, batch size, and model initialization.")
    add_body(doc, "TF-IDF builds a vocabulary from the corpus and gives more weight to terms that are informative within that corpus. In the implemented classifier, the vectorizer is fitted only on the training partition and then applied to the held-out records, avoiding direct use of test text during vocabulary fitting. Linear logistic regression and LinearSVC provide supervised decision boundaries over those sparse features; the third tree-based model is scikit-learn GradientBoostingClassifier, not the separate XGBoost library.")
    add_body(doc, "Sentence embeddings replace a large sparse vocabulary with a fixed-length dense vector. Cosine similarity can compare descriptions even when their exact wording differs, but an embedding is not a formal vulnerability ontology. It can emphasize generic words, miss scanner-specific abbreviations, and map a statement to a nearby but incorrect category. The choice between lexical and dense methods is therefore empirical: the former can be strong on repeated templates, while the latter is attractive when paraphrase and label availability matter.")

    add_section_heading(doc, "2.3 Unsupervised Clustering in Security Log and Alert Analysis")
    add_body(doc, "Clustering methods span several algorithmic families. K-Means partitions observations around a specified number of centroids [10]. Hierarchical agglomerative clustering instead starts with individual observations and repeatedly merges groups according to a linkage rule. A distance threshold controls the granularity without specifying the final cluster count in advance [11].")
    add_body(doc, "The silhouette coefficient summarizes within-cluster cohesion relative to the nearest alternative cluster [12]; the Davies-Bouldin index compares within-cluster dispersion with between-cluster separation [13]. Both are internal indices and can favor different partitions. Adjusted Rand Index (ARI) compares a partition with reference labels while correcting for chance [14]. These measures complement one another and should not be interpreted as proof that a cluster is operationally correct.")
    add_body(doc, "Agglomerative clustering starts with one cluster per observation. At each step, the algorithm evaluates candidate merges using a linkage criterion and the selected distance metric. Average linkage uses the average pairwise distance between the members of two candidate clusters. The configured distance threshold halts merging when the next merge would exceed the allowed dissimilarity; consequently, a larger threshold normally yields fewer, broader clusters.")
    add_body(doc, "The threshold is a product decision as much as a model parameter. A low threshold protects against false merges but leaves more separate alerts for analysts to review. A high threshold compresses the queue but can combine findings with distinct affected resources. The project therefore presents the threshold sweep as a trade-off curve, not as a search for a single universally optimal operating point.")

    add_section_heading(doc, "2.4 Automated Vulnerability Remediation and OWASP Knowledge Mapping")
    add_body(doc, "The OWASP Top 10 (2021 edition) is an awareness document that groups important web-application security risks into ten categories [15]. The Common Weakness Enumeration (CWE) provides a catalog of weakness types that can be used to connect specific findings to broader categories [4]. This project uses a local CWE-to-OWASP mapping and predefined playbook descriptions; the resulting match is a recommendation, not a verified remediation decision.")
    add_body(doc, "The distinction between a weakness identifier and a risk category matters in practice. A scanner may report a precise CWE or a vendor rule without an OWASP label; the mapping layer provides a framework-level summary that can help route work or organize a dashboard. OWASP categories are broad and overlap in operational context, so a nearest-description match should be reviewed alongside the alert evidence and the source-specific weakness identifier.")
    add_body(doc, "A remediation playbook turns the category into a set of general actions, not a patch for the affected code. An analyst must still confirm applicability, determine the vulnerable component and fix location, assess compensating controls, and run regression tests. The playbook is therefore an information-retrieval result intended to reduce lookup effort while leaving validation and remediation decisions with the responsible engineer.")

    add_section_heading(doc, "2.5 Comparative Summary and Identified Research Gaps")
    add_styled_table(doc,
        ["Approach", "Dedup Method", "Classification", "Training Data", "Cross-Scanner"],
        [
            ["Rule-Based SIEM", "Exact field match", "Manual rules", "No", "Limited"],
            ["TF-IDF + Clustering", "Lexical similarity", "Supervised ML", "Yes", "Partial"],
            ["BERT/Sentence-BERT", "Semantic similarity", "Fine-tuned", "Yes (large)", "Yes"],
            ["Proposed (MiniLM)", "Semantic clustering", "Zero-shot", "No", "Yes"],
        ])
    add_body(doc, "")
    add_body(doc, "Table 2.1: Comparative Summary of Alert Triage Approaches")
    add_body(doc, "This project explores a lightweight workflow that combines semantic alert grouping with zero-shot OWASP playbook recommendation. This is a scoped engineering contribution rather than a claim that no prior system combines these ideas. The evaluation focuses on a reproducible synthetic benchmark and should be extended to independently collected scanner output before making generalization claims.")
    add_body(doc, "Table 2.1 is a high-level comparison rather than a claim that every tool in a family has identical capabilities. Rule-based systems emphasize explicit logic; lexical models use token overlap; fine-tuned encoders rely on labeled examples; and the proposed category mapper compares pretrained representations with authored category text. The trade-off is between control and learned semantic coverage, with data availability and reviewability as practical constraints.")
    add_body(doc, "The project-specific gap is framed narrowly: how can a small prototype combine batch processing, semantic grouping, category recommendations, and a persistent analyst workflow when no project-labeled corpus is available? The work answers this as an implementation and controlled-benchmark study. It does not establish a new clustering algorithm or demonstrate performance against a production AppSec queue.")

    # ═════════════════════════════════════════════════════════════════════
    # CHAPTER 3: METHODOLOGY
    # ═════════════════════════════════════════════════════════════════════
    add_chapter_title(doc, "Chapter 3: Methodology")

    add_section_heading(doc, "3.1 Proposed System Architecture", page_break=False)
    add_body(doc, "The proposed system follows a modular architecture comprising five layers: input ingestion, NLP processing pipeline, semantic matching, persistence, and output visualization. Figure 3.1 presents the end-to-end system architecture.")
    add_figure(doc, os.path.join(BASE_DIR, "public_content", "architecture_diagram.png"),
               "System Architecture of the AI Security Alert Triage Tool", "3.1")
    add_body(doc, "The input layer accepts alert text and scanner metadata through the JSON API. The FastAPI service validates incoming batches before passing them to the processing pipeline: (1) text extraction and validation, (2) semantic encoding via all-MiniLM-L6-v2, (3) agglomerative clustering with cosine distance, and (4) primary OWASP category assignment and severity scoring. The assigned category links each cluster to its corresponding remediation playbook. The offline benchmark additionally ranks all ten category embeddings to calculate Top-3 hit rate; that evaluation measure should not be confused with the prototype API's primary-category output. Results are persisted to PostgreSQL and exposed through API endpoints and the Streamlit dashboard.")
    add_body(doc, "The running API accepts a validated JSON batch containing alert text and optional source and severity fields. The diagram groups scanner classes as upstream sources; vendor adapters for arbitrary SARIF or scanner-specific JSON are not implied by the current endpoint. The service validates the request, classifies severity, embeds text, clusters the batch, maps categories, and writes cluster, alert, and run records to PostgreSQL.")
    add_body(doc, "The dashboard and REST API are two access surfaces over the same triage concept. The dashboard can operate against a configured API or run the pipeline locally for a standalone demonstration. The embedding model and OWASP category vectors are initialized in the Python process; deployment therefore needs access to the model files or a prepared local cache and sufficient memory for model inference.")
    add_body(doc, "The architecture intentionally keeps model inference separate from database persistence. This clarifies responsibilities and leaves room to replace the encoder, clustering strategy, or storage layer. In the current prototype, however, processing is synchronous within the request path; a production system with large volumes would likely need background jobs, durable queues, idempotency keys, and an explicit model-version field.")

    add_section_heading(doc, "3.2 Database Schema and Entity-Relationship Design")
    add_body(doc, "The persistence layer uses PostgreSQL 15 with schema migrations managed by Alembic. Figure 3.2 presents the entity-relationship diagram for the four core tables.")
    add_figure(doc, os.path.join(BASE_DIR, "public_content", "er_diagram.png"),
               "Entity-Relationship Diagram of the PostgreSQL Schema", "3.2")
    add_body(doc, "The alerts table stores raw text, source, assigned severity, OWASP category, an uncalibrated similarity score, a false-positive flag, and an optional cluster foreign key. AlertCluster stores a display label, representative alert text, member count, dominant category, and average severity score. RemediationPlaybook keeps one record per category with structured steps and references. TriageRun records ingestion counts, cluster counts, duplicates suppressed, false positives detected, duration, and timestamp. UUID primary keys support references across records; indexes on severity, category, and cluster ID support common filters.")
    add_body(doc, "The model separates individual alert evidence from cluster summaries and run-level accounting. This simplifies queries for an analyst while preserving the original alert text. It also introduces consistency obligations: cluster counts and memberships must be updated together, and a persisted similarity score must not be presented as a probability without calibration.")
    add_body(doc, "The ingestion service creates cluster records first, flushes them to obtain their identifiers, then creates the alert rows that reference those clusters and finally stores one triage-run record. The API uses an asynchronous SQLAlchemy session and PostgreSQL UUID identifiers. Foreign-key relationships allow a reviewer to retrieve the cluster and its member alerts without losing the individual source text.")
    add_body(doc, "The schema is intentionally small for the project prototype. It does not yet include a scanner registry, raw input payload archive, per-finding source location, model/version provenance, analyst identity, or immutable audit log. Those fields would be important in a multi-tenant deployment and should be introduced with a migration and a data-retention policy rather than inferred from the current tables.")

    add_section_heading(doc, "3.3 Data Flow Diagram")
    add_body(doc, "Figure 3.3 presents the Level-1 Data Flow Diagram showing the flow of data between external entities (security scanners, security analysts), processing modules (P1 through P6), and data stores (D1 through D4).")
    add_figure(doc, os.path.join(BASE_DIR, "public_content", "dfd_level1.png"),
               "Level-1 Data Flow Diagram", "3.3")
    add_body(doc, "The flow begins when an upstream scanner or test client submits a batch. Request validation rejects an empty batch and enforces the configured maximum before expensive processing. The NLP engine derives severity and embeddings, assigns cluster labels and category recommendations, and creates the records that the database stores. The API response returns the run summary and cluster summaries; separate read routes provide paginated alerts and clusters.")
    add_body(doc, "The analyst is an external decision-maker in this model, not an automated control loop. An analyst can inspect alerts, query a playbook, and toggle a false-positive flag. That flag is stored on the alert, but it does not currently feed back into model training or automatically remove a record from future runs. The separation is important: the current diagram describes implemented data flows, while retraining from human feedback remains future work.")

    add_section_heading(doc, "3.4 Dataset Construction and Ground-Truth Annotation")
    add_body(doc, f"A seeded, template-generated benchmark dataset of {DATASET['total_alerts']} security alerts was constructed for controlled quantitative evaluation. The generator varies alert wording, components, parameters, dependency names and versions, scanners, and severities. These are synthetic records rather than findings exported from the named scanners. Table 3.1 summarizes the dataset characteristics.")

    add_styled_table(doc,
        ["Metric", "Value"],
        [
            ["Total alerts", str(DATASET["total_alerts"])],
            ["Ground-truth clusters", str(DATASET["total_ground_truth_clusters"])],
            ["Avg alerts per cluster", str(DATASET["avg_alerts_per_cluster"])],
            ["CWE coverage", f"{DATASET['cwe_coverage']} unique CWEs"],
            ["Vulnerability patterns", f"{len(DATASET['vulnerability_patterns'])} types"],
            ["SAST alerts", str(DATASET["scanner_type_distribution"].get("SAST", 0))],
            ["DAST alerts", str(DATASET["scanner_type_distribution"].get("DAST", 0))],
            ["SCA alerts", str(DATASET["scanner_type_distribution"].get("SCA", 0))],
        ])
    add_table_caption(doc, "Table 3.1: Benchmark Dataset Characteristics")
    add_body(doc, "Each generated alert receives an OWASP category and CWE identifier from its template family, using the included CWE-to-OWASP mapping [4], [15]. The generator assigns alerts from each vulnerability-pattern family to synthetic group identifiers and gives each group a shared component name. These labels provide controlled reference partitions; they are not analyst-validated judgments that every pair within a group is operationally duplicate.")

    add_figure(doc, os.path.join(BASE_DIR, "results", "figures", "fig_3_4_dataset_composition.png"),
               "Scanner, severity, and OWASP category composition of the synthetic benchmark", "3.4")
    add_body(doc, "Figure 3.4 is descriptive of the generated sample and should not be read as a prevalence estimate for real-world vulnerabilities. The scanner-class counts are 891 SAST, 645 DAST, and 464 SCA alerts. The severity counts are 173 critical, 518 high, 806 medium, 366 low, and 137 informational. OWASP class sizes range from 120 to 320 alerts.")
    add_body(doc, "The generator chooses a vulnerability-pattern family, CWE identifier, and alert wording template, then fills template slots with component names, parameters, versions, and related values. It attaches a scanner source from the appropriate scanner class and samples severity according to category-level weights. A seeded pseudorandom generator makes the corpus reproducible, but does not make the records representative of live scanner output.")
    add_body(doc, "The cluster identifiers are assigned within a vulnerability-pattern family and share a component value, producing controlled groups for ARI and NMI calculations. Because text variants and labels are created by the same generator, lexical models can exploit repeated terms. The benchmark is therefore useful for pipeline testing and controlled comparisons, but it is not an independent test of generalization to real projects.")

    add_section_heading(doc, "3.5 Mathematical Formulation")

    add_subsection_heading(doc, "3.5.1 Embedding Normalization")
    add_body(doc, "Given a raw alert text t, the sentence-transformer model f encodes it into a dense vector. The embedding is L2-normalized to enable cosine similarity computation via dot product:")
    add_equation(doc, "e = f(t) / ||f(t)||_2", "3.1")

    add_subsection_heading(doc, "3.5.2 Cosine Similarity")
    add_body(doc, "The cosine similarity between two normalized embeddings e_i and e_j is computed as their dot product:")
    add_equation(doc, "sim(e_i, e_j) = e_i . e_j", "3.2")

    add_subsection_heading(doc, "3.5.3 Agglomerative Clustering Distance")
    add_body(doc, "Agglomerative clustering with average linkage uses cosine distance as the dissimilarity measure:")
    add_equation(doc, "d(e_i, e_j) = 1 - sim(e_i, e_j)", "3.3")
    add_body(doc, "Two clusters are merged if their average pairwise distance falls below the threshold tau. The clustering terminates when no pair of clusters satisfies this condition.")

    add_subsection_heading(doc, "3.5.4 Alert Reduction Ratio")
    add_body(doc, "The alert reduction ratio quantifies the deduplication effectiveness:")
    add_equation(doc, "ARR = (1 - N_clusters / N_raw) x 100%", "3.4")

    add_subsection_heading(doc, "3.5.5 OWASP Classification Confidence")
    add_body(doc, "The system ranks each pre-computed OWASP category-description embedding against the alert embedding. The resulting cosine similarity is a ranking score, not a calibrated probability:")
    add_equation(doc, "score(e, c_k) = sim(e, embed(desc_k))", "3.5")
    add_body(doc, "The highest-scoring category is selected as the primary prediction; the top three scores can be shown as recommendations. They should not be interpreted as calibrated confidence values.")
    add_body(doc, "For clusters C_a and C_b, average linkage computes the mean cosine distance over all cross-cluster alert pairs. The algorithm merges the closest pair while that value remains at or below threshold tau. This aggregate rule can still merge a chain of related descriptions whose endpoints are less similar; threshold tuning and analyst review are therefore both required.")
    add_equation(doc, "D_avg(C_a, C_b) = (1 / |C_a||C_b|) Σ d(e_i, e_j)", "3.6")
    add_body(doc, "The alert reduction ratio compares the number of clusters with the number of input alerts. It describes compression, not the percentage of alerts correctly deduplicated. For the proposed result, (1 - 270/2000) × 100 = 86.5%. Cluster agreement metrics are needed alongside this ratio to assess whether the partition follows the reference grouping.")

    add_section_heading(doc, "3.6 Algorithmic Workflow")

    add_algorithm(doc, "Algorithm 1: Batch Alert Ingestion and Embedding", [
        "Input: Batch of raw alerts A = {a_1, a_2, ..., a_n}",
        "For each alert a_i in A: Validate and extract raw_text, source, metadata",
        "Classify severity for each alert using keyword matching with word-boundary regex",
        "Encode all alert texts: E = f(texts), where f is all-MiniLM-L6-v2",
        "L2-normalize all embeddings: e_i = E_i / ||E_i||_2",
        "Output: Normalized embedding matrix E of shape (n, 384) and severity labels",
    ])

    add_algorithm(doc, "Algorithm 2: Semantic Clustering and Retraining", [
        "Input: Embedding matrix E, distance threshold tau",
        "Compute pairwise cosine distance matrix D where D_ij = 1 - e_i . e_j",
        "Apply agglomerative clustering with average linkage and threshold tau",
        "For each cluster k: compute centroid as mean of member embeddings, normalized",
        "Identify representative alert as argmax_i sim(e_i, centroid_k)",
        "Assign dominant OWASP category by majority vote of member classifications",
        "Optional offline tuning: evaluate candidate tau values and select the best silhouette score",
        "Output: Cluster labels L, centroid indices, cluster metadata",
    ])

    add_algorithm(doc, "Algorithm 3: OWASP Playbook Retrieval", [
        "Input: Alert embedding e and pre-computed OWASP category embeddings {o_1, ..., o_10}",
        "Compute similarity scores: s_k = sim(e, o_k) for k = 1, ..., 10",
        "Select the highest-scoring category as the primary classification",
        "Retrieve the remediation playbook associated with that category",
        "Return the category, uncalibrated similarity score, and playbook",
        "For offline evaluation only, rank all categories and test whether the reference label is in the top three",
    ])
    add_body(doc, "The algorithms operate over one ingestion batch at a time. Cluster labels are local to the current batch and do not provide persistent identity across separate submissions. A future cross-run design would need a stable cluster registry, explicit merge/split semantics, and safeguards against silent re-assignment when embeddings or thresholds change.")

    add_section_heading(doc, "3.7 Implementation Stack")
    add_styled_table(doc,
        ["Component", "Technology", "Version"],
        [
            ["Language", "Python", "3.11+"],
            ["Web Framework", "FastAPI", "0.111.0"],
            ["Embedding Model", "all-MiniLM-L6-v2 (Sentence-Transformers)", "3.0.1"],
            ["Clustering", "scikit-learn (AgglomerativeClustering)", "1.5.0"],
            ["Database", "PostgreSQL", "15-alpine"],
            ["ORM", "SQLAlchemy (async)", "2.0.30"],
            ["Migrations", "Alembic", "1.13.1"],
            ["Containerization", "Docker + Docker Compose", "3.9"],
            ["Frontend", "Streamlit", "1.38+"],
        ])
    add_table_caption(doc, "Table 3.2: Implementation Technology Stack")

    add_section_heading(doc, "3.8 Security, Privacy, and Operational Boundaries")
    add_body(doc, "Several protective controls are implemented in the prototype: request batches are capped by configuration, list routes use bounded pagination, CORS origins are configurable, and the Docker image runs as a non-root user. Environment-based settings avoid placing deployment-specific values directly in the application source. These measures address basic operational hygiene but do not constitute a penetration test or a complete secure-deployment review.")
    add_body(doc, "Alert text can contain sensitive source paths, hostnames, package versions, or snippets of code. An operator should classify the data, restrict database and API access, use transport encryption at deployment boundaries, manage credentials through a secret store, and define retention and deletion policies. Logs should avoid copying full alert bodies unless there is a clear diagnostic need and access control.")
    add_body(doc, "The current CORS default is permissive for local development, and the prototype does not implement user authentication, tenant isolation, rate limiting, or authorization roles. These settings must be reviewed before exposing the API beyond a trusted development environment. The model's category similarity is also advisory: high-severity findings and suggested remediation should be reviewed by a qualified analyst.")
    add_body(doc, "A production readiness review should additionally cover dependency and container-image scanning, database backups and restore tests, secret rotation, resource limits, request timeouts, auditability, and monitoring of model latency and failure rates. Any change to the embedding model or clustering threshold can alter cluster membership, so model and configuration versions should be recorded with each run before the tool is used for longitudinal reporting.")

    # ═════════════════════════════════════════════════════════════════════
    # CHAPTER 4: EXPERIMENTAL RESULTS AND DISCUSSION
    # ═════════════════════════════════════════════════════════════════════
    add_chapter_title(doc, "Chapter 4: Experimental Results and Discussion")

    add_section_heading(doc, "4.1 Experimental Setup and Hardware/Software Environment", page_break=False)
    add_body(doc, "Evaluation used the 2,000-record synthetic corpus generated by scripts/generate_benchmark.py and the all-MiniLM-L6-v2 sentence-transformer. The evaluator reports 15.753 seconds to encode the corpus in the recorded run. Classification baselines use a stratified random 70/30 alert-level train/test split (random_state=42); related template families can therefore occur in both partitions. The clustering track evaluates the full corpus, and the reported per-alert clustering timings exclude embedding time. Hardware details were not captured by the evaluation script, so the timings should be treated as run-specific rather than portable service-level guarantees.")
    add_body(doc, "The evaluation has four distinct tracks: clustering agreement and separation, OWASP category ranking, serialization ablation, and batch processing throughput. They use different evaluation scopes and should not be combined into a single headline score. In particular, the clustering experiment is a full-corpus comparison, whereas the classification metrics are computed on the held-out portion of a random alert-level split.")
    add_body(doc, "The clustering threshold is fixed at cosine distance 0.35 for the main proposed result. A separate threshold sweep examines how cluster count and silhouette vary. The benchmark script also compares TF-IDF K-Means using the known number of reference clusters; that controlled setting makes the comparison reproducible but gives the baseline an oracle value not generally available at inference time.")

    add_section_heading(doc, "4.2 Alert Deduplication and Clustering Evaluation")
    cb = METRICS["clustering_benchmarks"]
    add_styled_table(doc,
        ["Method", "Clusters", "Reduction %", "Silhouette", "DBI", "ARI", "NMI"],
        [
            ["Exact CWE-ID Dedup",
             str(cb["Exact CWE-ID Dedup"]["n_clusters"]),
             str(cb["Exact CWE-ID Dedup"]["alert_reduction_pct"]),
             str(cb["Exact CWE-ID Dedup"]["silhouette"]),
             str(cb["Exact CWE-ID Dedup"]["davies_bouldin"]),
             str(cb["Exact CWE-ID Dedup"]["ari"]),
             str(cb["Exact CWE-ID Dedup"]["nmi"])],
            ["TF-IDF + K-Means",
             str(cb["TF-IDF + K-Means"]["n_clusters"]),
             str(cb["TF-IDF + K-Means"]["alert_reduction_pct"]),
             str(cb["TF-IDF + K-Means"]["silhouette"]),
             str(cb["TF-IDF + K-Means"]["davies_bouldin"]),
             str(cb["TF-IDF + K-Means"]["ari"]),
             str(cb["TF-IDF + K-Means"]["nmi"])],
            ["MiniLM + Agglom. (Proposed)",
             str(cb["MiniLM + Agglomerative (Proposed)"]["n_clusters"]),
             str(cb["MiniLM + Agglomerative (Proposed)"]["alert_reduction_pct"]),
             str(cb["MiniLM + Agglomerative (Proposed)"]["silhouette"]),
             str(cb["MiniLM + Agglomerative (Proposed)"]["davies_bouldin"]),
             str(cb["MiniLM + Agglomerative (Proposed)"]["ari"]),
             str(cb["MiniLM + Agglomerative (Proposed)"]["nmi"])],
        ])
    add_body(doc, "")
    add_body(doc, "Table 4.1: Alert Deduplication and Clustering Benchmark Results")
    add_body(doc, f"The proposed MiniLM + Agglomerative approach formed {cb['MiniLM + Agglomerative (Proposed)']['n_clusters']} clusters from 2,000 alerts, a reduction of {cb['MiniLM + Agglomerative (Proposed)']['alert_reduction_pct']}%. Its Davies-Bouldin Index ({cb['MiniLM + Agglomerative (Proposed)']['davies_bouldin']}) is the lowest among these runs, while its ARI ({cb['MiniLM + Agglomerative (Proposed)']['ari']}) is below the TF-IDF baseline ({cb['TF-IDF + K-Means']['ari']}). The TF-IDF K-Means baseline was run with k set to the known ground-truth cluster count, so it has access to information unavailable in an unlabeled deployment. The exact CWE-ID baseline has an especially high reduction because it collapses all records sharing a CWE; that reduction should not be equated with correct operational deduplication.")
    add_body(doc, "The metrics capture different properties. Silhouette and Davies-Bouldin summarize geometric separation in the represented feature space, while ARI and NMI compare the predicted partition with synthetic reference groups. A method can therefore achieve a favorable separation score while disagreeing with the chosen labels. For a real triage workflow, false merges and missed duplicates have different costs and should be measured with analyst-validated pairwise judgments.")

    add_section_heading(doc, "4.3 OWASP Playbook Classification Comparison")
    cls = METRICS["classification_benchmarks"]
    add_styled_table(doc,
        ["Method", "Accuracy", "Macro-P", "Macro-R", "Macro-F1", "Top-3 HR", "Training"],
        [
            ["Keyword/Regex", f"{cls['Keyword/Regex']['accuracy']}%", f"{cls['Keyword/Regex']['macro_precision']}%", f"{cls['Keyword/Regex']['macro_recall']}%", f"{cls['Keyword/Regex']['macro_f1']}%", "—", "No"],
            ["TF-IDF + LR", f"{cls['TF-IDF + Log. Regression']['accuracy']}%", f"{cls['TF-IDF + Log. Regression']['macro_precision']}%", f"{cls['TF-IDF + Log. Regression']['macro_recall']}%", f"{cls['TF-IDF + Log. Regression']['macro_f1']}%", f"{cls['TF-IDF + Log. Regression']['top3_hit_rate']}%", "Yes"],
            ["TF-IDF + SVM", f"{cls['TF-IDF + Linear SVM']['accuracy']}%", f"{cls['TF-IDF + Linear SVM']['macro_precision']}%", f"{cls['TF-IDF + Linear SVM']['macro_recall']}%", f"{cls['TF-IDF + Linear SVM']['macro_f1']}%", f"{cls['TF-IDF + Linear SVM']['top3_hit_rate']}%", "Yes"],
            ["TF-IDF + Gradient Boosting", f"{cls['TF-IDF + Gradient Boosting']['accuracy']}%", f"{cls['TF-IDF + Gradient Boosting']['macro_precision']}%", f"{cls['TF-IDF + Gradient Boosting']['macro_recall']}%", f"{cls['TF-IDF + Gradient Boosting']['macro_f1']}%", f"{cls['TF-IDF + Gradient Boosting']['top3_hit_rate']}%", "Yes"],
            ["MiniLM (Proposed)", f"{cls['MiniLM Semantic (Proposed)']['accuracy']}%", f"{cls['MiniLM Semantic (Proposed)']['macro_precision']}%", f"{cls['MiniLM Semantic (Proposed)']['macro_recall']}%", f"{cls['MiniLM Semantic (Proposed)']['macro_f1']}%", f"{cls['MiniLM Semantic (Proposed)']['top3_hit_rate']}%", "No"],
        ])
    add_body(doc, "")
    add_body(doc, "Table 4.2: OWASP Classification Benchmark Results")
    add_body(doc, "The supervised TF-IDF models score 100% on this random alert-level test split. Because many records share generated vocabulary and template families across the train and test partitions, this result is likely optimistic and does not establish performance on unseen vulnerability patterns. The Gradient Boosting implementation is scikit-learn's GradientBoostingClassifier; it is not XGBoost.")
    add_body(doc, f"The zero-shot MiniLM mapper obtains {cls['MiniLM Semantic (Proposed)']['accuracy']}% accuracy and a Top-3 hit rate of {cls['MiniLM Semantic (Proposed)']['top3_hit_rate']}% on the same split. The Top-3 figure means the mapped reference OWASP label appears among the three highest similarity scores for this test set; it is not evidence of production generalization. The keyword/regex baseline scores {cls['Keyword/Regex']['accuracy']}% accuracy under the same evaluation setup.")
    add_body(doc, "The methods represent different operational trade-offs. Keyword rules are transparent and inexpensive but depend on vocabulary coverage. TF-IDF classifiers learn discriminative corpus terms and require labeled examples. The zero-shot mapper avoids fitting the benchmark labels but depends on the quality of category descriptions and embedding compatibility. The Top-3 ranking can support analyst navigation, while automatic assignment should use independent validation and calibrated decision thresholds.")

    add_section_heading(doc, "4.4 Confusion Matrix and Misclassification Error Analysis")
    add_figure(doc, os.path.join(BASE_DIR, "results", "figures", "fig_4_1_confusion_matrix.png"),
               "Confusion Matrix for the Proposed Semantic Classifier (all-MiniLM-L6-v2)", "4.1")
    add_body(doc, "The largest off-diagonal counts in Figure 4.1 are true A01 predicted as A10 (22 cases), true A04 predicted as A07 (15), and true A05 predicted as A01 (13). These errors show that category descriptions and alert language can overlap, but the confusion matrix alone does not identify their textual causes. A follow-up error review should inspect the underlying examples before changing category descriptions or mapping rules.")
    add_body(doc, "A useful manual review would record the alert text, reference label, predicted label, top candidate similarities, and the reason a reviewer accepts or rejects the mapping. This would distinguish ambiguous taxonomy boundaries from uninformative alerts, synthetic template artifacts, and category-description gaps. No such human adjudication was part of the current experiment.")

    add_section_heading(doc, "4.5 Baseline Comparison Visualization")
    add_figure(doc, os.path.join(BASE_DIR, "results", "figures", "fig_4_2_baseline_comparison.png"),
               "Grouped Bar Chart Comparing All 5 Classification Models", "4.2")
    add_body(doc, "The visualization should be read alongside the split design and per-class metrics rather than as an independent validation. A random alert-level split allows repeated templates or family-specific phrases to occur on both sides, which can inflate supervised model scores. A stronger follow-up would hold out entire vulnerability-pattern families and report confidence intervals across multiple seeds.")

    add_section_heading(doc, "4.6 Ablation Study on Alert Serialization Templates")
    abl = METRICS["ablation_study"]
    add_styled_table(doc,
        ["Variant", "Description", "Accuracy", "Macro-F1"],
        [
            ["A", "First 50 raw-text characters", f"{abl['Title Only']['accuracy']}%", f"{abl['Title Only']['macro_f1']}%"],
            ["B", "Full raw text", f"{abl['Full Raw Text']['accuracy']}%", f"{abl['Full Raw Text']['macro_f1']}%"],
            ["C (Proposed)", "Structured: [type] [sev] text | CWE", f"{abl['Structured Template (Proposed)']['accuracy']}%", f"{abl['Structured Template (Proposed)']['macro_f1']}%"],
        ])
    add_body(doc, "")
    add_body(doc, "Table 4.3: Ablation Study Results — Alert Serialization Variants")
    add_body(doc, "This exploratory ablation is evaluated on the full corpus rather than a held-out split. Variant C explicitly appends the CWE identifier, which is deterministically associated with the OWASP reference label in this dataset; its result is therefore subject to label leakage and is not a fair estimate of predictive performance. The measured scores describe this particular serialization experiment only.")
    add_body(doc, "The experiment still demonstrates why feature construction must be audited for target leakage. For a defensible comparison, the CWE field should be removed or masked, the variants should share the same family-disjoint train/test partitions, and all preprocessing should be fit only on training data. The current numbers should not be used to claim that structured serialization independently improves generalization.")

    add_section_heading(doc, "4.7 Threshold Sensitivity Analysis")
    add_figure(doc, os.path.join(BASE_DIR, "results", "figures", "fig_4_3_alert_reduction_threshold.png"),
               "Cosine Similarity Threshold vs. Alert Reduction Ratio and Silhouette Score", "4.3")
    add_body(doc, "The evaluator sweeps the agglomerative distance threshold from 0.05 to 0.90; the corresponding cosine similarity values shown in Figure 4.3 are 1 minus that distance. The highest recorded silhouette score occurs at distance threshold 0.15 (similarity 0.85), where 937 clusters remain. The selected distance threshold 0.35 (similarity 0.65) produces 270 clusters and 86.5% reduction, with a silhouette score of 0.4515. A high reduction can over-merge findings, so the operating point must be chosen against task-specific error costs.")
    add_body(doc, "Threshold selection is a product decision as much as a geometric optimization. A conservative setting tends to preserve more alerts and may leave duplicates for analysts; an aggressive setting reduces volume but risks combining distinct weaknesses. Before deployment, candidate thresholds should be assessed against labeled duplicate/non-duplicate alert pairs, with a review workflow for uncertain cluster membership.")

    add_section_heading(doc, "4.8 Prototype Walkthrough")
    add_body(doc, "The prototype exposes alert ingestion, cluster listing and detail, playbook retrieval, and dashboard metric routes through FastAPI. The Streamlit interface provides batch triage, a cluster explorer with mapped remediation steps, and system-health views. In standalone mode the dashboard can run the processing pipeline locally; in API mode it can use a configured service URL. These surfaces demonstrate the workflow, but the benchmark's offline evaluation does not measure database-backed API latency or validate operational deployment at scale.")
    add_body(doc, "A representative workflow is: submit a batch, review the run summary, open a cluster, compare its member alerts and representative text, inspect the category and playbook, and mark false-positive evidence where appropriate. Keeping the original alert visible alongside the cluster summary is important because aggregation should reduce repetitive review, not hide evidence or remove scanner-specific context.")

    add_section_heading(doc, "4.9 System Latency, Throughput, and Scalability Analysis")
    tp = METRICS["throughput_benchmarks"]
    add_styled_table(doc,
        ["Batch Size", "Latency (ms)", "Throughput (alerts/sec)", "ms/alert"],
        [[str(t["batch_size"]), str(t["latency_ms"]), str(t["throughput_alerts_per_sec"]), str(t["ms_per_alert"])] for t in tp])
    add_body(doc, "")
    add_body(doc, "Table 4.4: Batch Ingestion Throughput Benchmarks")
    add_figure(doc, os.path.join(BASE_DIR, "results", "figures", "fig_4_4_api_throughput.png"),
               "Batch Ingestion Throughput and Latency", "4.4")
    add_body(doc, f"This local benchmark measures text embedding plus clustering after a short model warm-up; it does not include HTTP, database, or dashboard overhead and is not an end-to-end API throughput test. It peaks at approximately {max(t['throughput_alerts_per_sec'] for t in tp)} alerts per second for batches of 250 to 500. The recorded batch=250 elapsed time is {tp[3]['latency_ms']} ms. Results are hardware- and runtime-dependent.")
    add_body(doc, "The measurements show the expected batch trade-off: larger batches amortize fixed model-call overhead, but require more memory and can increase the time before an analyst receives results. The production capacity limit should be chosen using end-to-end tests under realistic concurrent requests, database writes, and resource constraints. No service-level objective or production capacity claim is made from this microbenchmark.")

    # ═════════════════════════════════════════════════════════════════════
    # CHAPTER 5: CONCLUSION AND FUTURE SCOPE
    # ═════════════════════════════════════════════════════════════════════
    add_chapter_title(doc, "Chapter 5: Conclusion and Future Scope")

    add_section_heading(doc, "5.1 Summary of Work Accomplished", page_break=False)
    add_body(doc, "This project designed, implemented, and evaluated a prototype for security-alert triage in DevSecOps workflows. The key accomplishments are:")
    accomplishments = [
        "A semantic alert grouping pipeline using all-MiniLM-L6-v2 embeddings and agglomerative clustering, producing an 86.5% cluster-count reduction on the 2,000-record synthetic benchmark.",
        "A zero-shot OWASP category mapper with 69.0% top-1 accuracy and an 89.0% Top-3 hit rate on the benchmark's alert-level test split.",
        "A prototype comprising a FastAPI REST API, PostgreSQL persistence, Docker packaging, Alembic migrations, and a three-tab Streamlit dashboard.",
        "A seeded synthetic benchmark with comparisons across clustering, classification, serialization, and batch-processing dimensions.",
    ]
    for i, a in enumerate(accomplishments, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.5)
        run = p.add_run(f"{i}. {a}")
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
    add_body(doc, "Together, these deliverables demonstrate a complete prototype workflow from alert input through grouping, category recommendation, persistence, and visual inspection. The work emphasizes reproducible experiments and transparent caveats: the system is a decision-support aid, and the synthetic benchmark is a controlled engineering test rather than a substitute for real scanner evaluation.")

    add_section_heading(doc, "5.2 Limitations")
    add_body(doc, "Several limitations are important. First, the benchmark is template-generated rather than sourced from live scanner outputs; the random alert-level split can place related templates in training and testing, making the supervised scores optimistic. Second, the synthetic group labels do not establish that alerts are duplicates in a real workflow. Third, the structured-text ablation includes a CWE identifier associated with the reference OWASP label, introducing leakage. Fourth, the semantic mapping score is uncalibrated, and the system has not been evaluated on independent alerts, analyst decisions, or a production API workload. The prototype also does not incorporate analyst feedback to improve its mappings over time.")
    add_body(doc, "Further constraints include the absence of repeated-seed confidence intervals, limited evidence about performance on long or multilingual alert text, and no measurement of category calibration or human review time saved. The named scanner products are conceptual upstream sources; the API currently accepts the project's defined JSON schema and does not provide complete vendor-specific or SARIF adapters. These boundaries delimit what can be concluded from this implementation.")

    add_section_heading(doc, "5.3 Future Scope")
    add_body(doc, "Several directions for future research and development are identified:")
    future = [
        "LLM-Based Patch Diff Generation: Integrating large language models to generate specific code patches or pull request suggestions based on the identified vulnerability and remediation playbook.",
        "Analyst Feedback Loop: Collecting reviewed false positives and cluster corrections, then evaluating whether feedback improves grouping and mapping.",
        "Native CI/CD Integration: Developing GitHub Actions and GitLab CI plugins that automatically trigger triage on scanner output artifacts and post cluster summaries as PR comments.",
        "Real-World Dataset Evaluation: Extending the benchmark with real SARIF outputs from public vulnerability scanning campaigns (e.g., OWASP Juice Shop scans, NVD CVE feeds) to validate generalization.",
        "Multi-Language Support: Extending the embedding pipeline to handle vulnerability descriptions in multiple natural languages using multilingual sentence-transformer models.",
    ]
    for i, f_item in enumerate(future, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.5)
        run = p.add_run(f"{i}. {f_item}")
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)
    add_body(doc, "A prioritized next evaluation would first remove target leakage and create family-disjoint train, validation, and test partitions. It would then collect a privacy-reviewed real alert corpus with analyst-adjudicated duplicate pairs and category labels, compare multiple random seeds, and measure precision/recall at operational thresholds. In parallel, deployment hardening should add authentication, audit trails, stable cross-run cluster identity, and monitoring. These steps would convert the current proof of concept into a more reliable candidate for controlled pilot use.")

    # ═════════════════════════════════════════════════════════════════════
    # REFERENCES
    # ═════════════════════════════════════════════════════════════════════
    add_chapter_title(doc, "References")

    references = [
        '[1] OWASP Foundation, "DevSecOps Guideline," OWASP. [Online]. Available: https://owasp.org/www-project-devsecops-guideline/',
        '[2] M. Souppaya, K. Scarfone, and D. Dodson, "Secure Software Development Framework (SSDF) Version 1.1: Recommendations for Mitigating the Risk of Software Vulnerabilities," NIST SP 800-218, 2022. doi: 10.6028/NIST.SP.800-218.',
        '[3] OASIS, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, 2020. [Online]. Available: https://docs.oasis-open.org/sarif/sarif/v2.1.0/',
        '[4] MITRE Corporation, "Common Weakness Enumeration (CWE)," [Online]. Available: https://cwe.mitre.org/',
        '[5] P. Cichonski, T. Millar, T. Grance, and K. Scarfone, "Computer Security Incident Handling Guide," NIST SP 800-61 Rev. 2, 2012. doi: 10.6028/NIST.SP.800-61r2.',
        '[6] G. Salton and C. Buckley, "Term-weighting approaches in automatic text retrieval," Information Processing & Management, vol. 24, no. 5, pp. 513-523, 1988.',
        '[7] J. Devlin, M.-W. Chang, K. Lee, and K. Toutanova, "BERT: Pre-training of Deep Bidirectional Transformers for Language Understanding," in Proc. NAACL-HLT, pp. 4171-4186, 2019. doi: 10.18653/v1/N19-1423.',
        '[8] N. Reimers and I. Gurevych, "Sentence-BERT: Sentence Embeddings using Siamese BERT-Networks," in Proc. EMNLP-IJCNLP, pp. 3982-3992, 2019. doi: 10.18653/v1/D19-1410.',
        '[9] W. Wang et al., "MiniLM: Deep Self-Attention Distillation for Task-Agnostic Compression of Pre-Trained Transformers," in Proc. NeurIPS, vol. 33, pp. 5776-5788, 2020.',
        '[10] J. MacQueen, "Some Methods for Classification and Analysis of Multivariate Observations," in Proc. 5th Berkeley Symposium on Mathematical Statistics and Probability, vol. 1, pp. 281-297, 1967.',
        '[11] F. Murtagh and P. Contreras, "Algorithms for Hierarchical Clustering: An Overview II," Wiley Interdisciplinary Reviews: Data Mining and Knowledge Discovery, vol. 7, no. 6, e1219, 2017. doi: 10.1002/widm.1219.',
        '[12] P. J. Rousseeuw, "Silhouettes: A graphical aid to the interpretation and validation of cluster analysis," Journal of Computational and Applied Mathematics, vol. 20, pp. 53-65, 1987. doi: 10.1016/0377-0427(87)90125-7.',
        '[13] D. L. Davies and D. W. Bouldin, "A Cluster Separation Measure," IEEE Transactions on Pattern Analysis and Machine Intelligence, vol. PAMI-1, no. 2, pp. 224-227, 1979. doi: 10.1109/TPAMI.1979.4766909.',
        '[14] L. Hubert and P. Arabie, "Comparing partitions," Journal of Classification, vol. 2, pp. 193-218, 1985. doi: 10.1007/BF01908075.',
        '[15] OWASP Foundation, "OWASP Top 10 - 2021," [Online]. Available: https://owasp.org/Top10/',
        '[16] FastAPI, "FastAPI Documentation," [Online]. Available: https://fastapi.tiangolo.com/',
        '[17] Streamlit, "Streamlit Documentation," [Online]. Available: https://docs.streamlit.io/',
        '[18] F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," Journal of Machine Learning Research, vol. 12, pp. 2825-2830, 2011.',
    ]
    for ref in references:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.left_indent = Inches(0.4)
        p.paragraph_format.first_line_indent = Inches(-0.4)
        run = p.add_run(ref)
        run.font.name = "Times New Roman"
        run.font.size = Pt(12)

    # ── Save ─────────────────────────────────────────────────────────────
    output_path = os.environ.get(
        "REPORT_OUTPUT",
        os.path.join(BASE_DIR, "AI_Security_Alert_Triage_Report.docx"),
    )
    doc.save(output_path)
    print(f"\nReport saved to: {output_path}")
    print(f"File size: {os.path.getsize(output_path):,} bytes")
    return output_path


if __name__ == "__main__":
    print("Generating B.Tech Minor Project Report ...")
    build_report()
    print("Done.")
