"""Part 3 report formats use the same scoped figures and safe export writers."""
import io

from openpyxl import load_workbook
from pptx import Presentation

from tests.vm.conftest import weekly
from tests.vm.test_vm_api import W1, W2, base_rows


def test_report_variants_scope_and_matrix_parity(client, org):
    admin, foreign = org["h"]["admin"], org["h"]["other"]
    weekly(client, admin, W1, "corp.csv", base_rows())
    weekly(client, admin, W2, "corp.csv", base_rows())
    params = {"estates": "CORP", "host_type": "S", "period": "all"}
    for kind in ("quick", "week_change", "executive", "matrix"):
        path = "/api/vm/exports/deck"
        query = params | {"kind": kind}
        result = client.get(path, headers=admin, params=query)
        assert result.status_code == 200
        deck = Presentation(io.BytesIO(result.content))
        assert 1 < len(deck.slides) < 25
        assert client.get(path, headers=foreign, params=query).status_code == 404
    matrix = client.get("/api/vm/matrix", headers=admin, params=params).json()
    workbook = client.get("/api/vm/exports/matrix.xlsx", headers=admin, params=params)
    ws = load_workbook(io.BytesIO(workbook.content))["Severity and age"]
    assert {values[0]: values[-1] for values in ws.iter_rows(min_row=2, values_only=True)} == matrix["totals"]
    review = client.get("/api/vm/exports/week-in-review.xlsx", headers=admin, params=params)
    assert load_workbook(io.BytesIO(review.content))["Week in review"]["B2"].value == 4
    for path in ("matrix.xlsx", "week-in-review.xlsx"):
        assert client.get("/api/vm/exports/" + path, headers=foreign, params=params).status_code == 404
