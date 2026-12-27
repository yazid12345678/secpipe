import io, os, re, uuid, datetime
from jinja2 import Environment, FileSystemLoader, select_autoescape

TPL_DIR = os.path.join(os.path.dirname(__file__), "..", "web", "templates")
env = Environment(loader=FileSystemLoader(TPL_DIR), autoescape=select_autoescape(["html"]))

def _brk(text, pdf=False):
    # xhtml2pdf tidak memecah string panjang tanpa spasi -> sisipkan spasi (hanya di PDF)
    return re.sub(r"(\S{38})(?=\S)", r"\1 ", str(text)) if pdf else text

env.filters["brk"] = _brk

def render_html(result, project_name, pdf=False):
    return env.get_template("report.html").render(
        r=result, name=project_name, pdf=pdf, now=datetime.datetime.now().strftime("%d %B %Y %H:%M"))

def render_pdf(result, project_name):
    from xhtml2pdf import pisa
    buf = io.BytesIO()
    status = pisa.CreatePDF(render_html(result, project_name, pdf=True), dest=buf)
    if status.err:
        raise RuntimeError("Gagal membuat PDF")
    return buf.getvalue()

def build_cyclonedx(result, project_name):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "component": {"type": "application", "name": project_name},
                     "tools": [{"name": "SecPipe"}]},
        "components": [{"type": "library", "name": c["name"], "version": c["version"], "purl": c["purl"]}
                       for c in result["sbom"]],
    }
