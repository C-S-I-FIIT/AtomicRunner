from typing import Dict, List, Optional, Any
from reptor import Reptor
from datetime import datetime

import os
import logging
import yaml

class SysReptorProjectManager:

    def __init__(self, reptor: Reptor):
        self.reptor = reptor
        self.config = self._load_config()
        self.host_projects = {}  # Cache for host -> project_id mapping
        self.logger = logging.getLogger(__name__)
        self.default_project_design = os.environ.get("REPTOR_DEFAULT_PROJECT_DESIGN", "default-design-id")

    def _load_config(self) -> Dict[str, Any]:
        try:
            with open("./config/config.yaml", "r") as file:
                config = yaml.safe_load(file)
                return config
        except Exception as e:
            self.logger.error(f"Failed to load config: {e}")
            return {}

    def get_or_create_project_for_host(self, hostname: str, tags: Optional[List[str]] = None) -> str:
        project_name = hostname+"-"+str(datetime.now().date()).replace("-", "")
        try:
            # Check cache first
            if project_name in self.host_projects:
                return self.host_projects[project_name]

            # Search for existing project
            projects = self.reptor.api.projects.search(search_term=project_name)
            for project in projects:
                if hostname.lower() in project.name.lower():
                    self.host_projects[project_name] = project.id
                    self.logger.info(f"Found existing project for {project_name}: {project.id}")
                    return project.id

            # Create new project
            project_name = f"Atomic Runner - {project_name}"
            project_tags = ["atomic-runner", project_name]
            if tags:
                project_tags.extend(tags)

            new_project = self.reptor.api.projects.create_project(
                name=project_name,
                project_design=self.default_project_design,
                tags=project_tags
            )

            self.host_projects[project_name] = new_project.id
            self.logger.info(f"Created new project for {project_name}: {new_project.id}")
            return new_project.id

        except Exception as e:
            self.logger.error(f"Failed to get/create project for {project_name}: {e}")
            raise

    def create_finding(self, hostname: str, finding_data: Dict[str, Any]) -> Optional[str]:
        try:
            # Get/create project for host
            project_id = self.get_or_create_project_for_host(hostname)

            # Switch to project context
            self.reptor.api.projects.init_project(project_id)

            # Create finding directly
            finding = self.reptor.api.projects.create_finding(finding_data)
            self.logger.info(f"Created finding in project for {hostname}")
            return finding.id

        except Exception as e:
            self.logger.error(f"Failed to create finding for {hostname}: {e}")
            return None

    def _update_executive_summary(self, summary: str) -> None:
        self.reptor.api.projects.update_section("executive_summary",
            {"data": {"executive_summary": summary}}
         )

    def _update_scope(self, scope: str = "") -> None:
        self.reptor.api.projects.update_section("scope",
            {"data": {"scope": scope}}
         )

    def _update_customer(self) -> None:
         customer_info = self.config.get("customer", {}).get("organization", "")
         self.reptor.api.projects.update_section("customer",
            {"data": {"customer": customer_info}}
         )

    def _update_other(self) -> None:
         pentester = self.config.get("tester", {})
         self.reptor.api.projects.update_section("other",
            {"data": {"lead_pentester": {
            "email": pentester.get("email", ""),
            "name": pentester.get("name", ""),
            "phone": pentester.get("phone", "")
            }}}
         )

    def _update_appendix(self, appendix: str) -> None:
         excluded = self.config.get("exclude-tests", [])
         excluded_count = len(excluded)

    def get_findings(self) -> List:
        try:
            return self.reptor.api.projects.get_findings()
        except Exception as e:
            self.logger.error(f"Failed to get findings")
            return []
