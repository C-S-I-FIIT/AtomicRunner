import os
import logging
import yaml

from typing import Dict, Any, List, Optional
from mitreattack.stix20 import MitreAttackData
from reptor import Reptor

from .LlmService import LlmService
from .SysReptorProjectManager import SysReptorProjectManager
from .FindingDataBuilder import FindingDataBuilder


class ReportService:
    def __init__(self):
        self.reptor = Reptor(
            server=os.environ.get("REPTOR_SERVER"),
            token=os.environ.get("REPTOR_TOKEN"),
        )

        self.config = self._load_config()

        # Initialize MITRE ATT&CK data
        self.mitre_attack_data = MitreAttackData("./resources/enterprise-attack.json")
        self.llm_service = LlmService(self.config.get("ai_models", {}).get("report_enrichment", {}).get("model", ""))
        self.llm_service_cvss = LlmService(self.config.get("ai_models", {}).get("cvss_creator", {}).get("model", ""))
        # Initialize service managers
        self.project_manager = SysReptorProjectManager(self.reptor)
        self.finding_builder = FindingDataBuilder(self.mitre_attack_data, self.config, self.reptor, llm_service=self.llm_service_cvss)


        # Setup logging
        self.logger = logging.getLogger(__name__)

    def _load_config(self) -> Dict[str, Any]:
        try:
            with open("./config/config.yaml", "r") as file:
                config = yaml.safe_load(file)
                return config
        except Exception as e:
            self.logger.error(f"Failed to load config: {e}")
            return {}

    def process_ttp_for_host(self, hostname: str, ttp_id: str, atomic_data: Dict[str, Any],
                           tags: Optional[List[str]] = None, report_org: str = "", command_output: str = "") -> Dict[str, str]:
        try:
            project_id = self.project_manager.get_or_create_project_for_host(report_org, tags)

        # Switch to project context
            self.reptor.api.projects.init_project(project_id)

            # Build finding data first to get the title/name
            finding_data = self.finding_builder.build_finding_raw_data(ttp_id, atomic_data, hostname, command_output=command_output)
            finding_title = finding_data.get("data", "").get("title", f"TTP {ttp_id}")

            # Check if a finding with the same title already exists
            existing_findings = self.reptor.api.projects.get_findings()
            existing_finding = None

            for finding in existing_findings:
                if finding.data.title in finding_title:
                    existing_finding = finding
                    break

            if existing_finding:
                # Update existing finding
                self.logger.info(f"Updating existing finding: {finding_title}")
                self.reptor.api.projects.update_finding(existing_finding.id, finding_data)
                finding_id = existing_finding.id
                status = "updated"
            else:
                # Create new finding
                self.logger.info(f"Creating new finding: {finding_title}")
                finding_raw = self.reptor.api.projects.create_finding(finding_data)

                if not finding_raw:
                    return {"error": "Failed to create finding"}

                finding_id = finding_raw.id
                status = "created"

            if not finding_id:
                return {"error": "Failed to process finding"}

            return {
                "finding_id": finding_id,
                "project_id": project_id,
                "hostname": hostname,
                "ttp_id": ttp_id,
                "status": status
            }

        except Exception as e:
            self.logger.error(f"Failed to process TTP {ttp_id} for host {hostname}: {e}")
            return {"error": str(e)}

    def set_report_base_components(self, hostname:str, tags: Optional[List[str]] = None):
        # print(self.llm_service.get_llm_response("What are you doing"))
        try:
            project_id = self.project_manager.get_or_create_project_for_host(hostname, tags)
            self.reptor.api.projects.init_project(project_id)

            scope_content = self.llm_service.get_llm_response(f"Create me please a scope and methodology section into my report based on the scope information {self.config.get('config', {}).get('hosts', [])}. Use markdown format. And please also mention that we are using the PTES methodology. ")
            self.project_manager._update_scope(scope=str(scope_content.choices[0].message.content))
            self.project_manager._update_customer()
            self.project_manager._update_other()
            findings = self.project_manager.get_findings()
            finding_context = self.llm_service.get_llm_response(f"Create me please a summary from these findings: \"{findings}\"", self.config.get("report_enrichment", {}).get("service_input_summary", ""))
            self.project_manager._update_executive_summary(str(finding_context.choices[0].message.content))
        except Exception as e:
            self.logger.error(f"Failed to process scope for report {hostname}: {e}")
            return {"error": str(e)}
