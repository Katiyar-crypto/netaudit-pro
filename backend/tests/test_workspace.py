from app.database import Database


def test_organization_and_project_persistence(tmp_path):
    database = Database(tmp_path / "workspace.db")
    database.seed_workspace()
    organizations = database.list_organizations()
    assert any(x["organization_id"] == "org-default" for x in organizations)

    organization = database.create_organization("Test Organization")
    assert organization is not None
    project = database.create_project(
        organization["organization_id"], "Firewall Audit", "Quarterly baseline"
    )
    assert project is not None
    assert database.get_project(project["project_id"])["name"] == "Firewall Audit"
    assert database.list_projects(organization["organization_id"])[0]["project_id"] == project["project_id"]


def test_executive_summary_empty_project(tmp_path):
    database = Database(tmp_path / "summary.db")
    database.seed_workspace()
    summary = database.executive_summary("default")
    assert summary["audit_count"] == 0
    assert summary["device_count"] == 0
    assert summary["finding_count"] == 0
    assert summary["average_risk_score"] == 0
