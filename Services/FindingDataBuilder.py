from typing import Dict, Any
from mitreattack.stix20 import MitreAttackData
from Services.LlmService import LlmService
from helpers.AppendTechniquesToNavigatorHelper import append_techniques_to_layer

import logging
import re

class FindingDataBuilder:

    def __init__(self, mitre_data: MitreAttackData, config, reptor_client=None, llm_service: LlmService = None):
        self.mitre_attack_data = mitre_data
        self.reptor_client = reptor_client
        self.logger = logging.getLogger(__name__)
        self.llm_service = llm_service
        self.config = config

    def build_finding_raw_data(self, ttp_id: str, atomic_data: Dict[str, Any], hostname: str, command_output:str="") -> Dict[str, Any]:
        try:
            # Get MITRE data
            ttp = self.mitre_attack_data.get_object_by_attack_id(ttp_id, "attack-pattern")
            if ttp and hasattr(ttp, 'kill_chain_phases') and isinstance(ttp.kill_chain_phases, list):
                append_techniques_to_layer(ttp_id, ttp.kill_chain_phases, 0)

            # # Build the data structure for FindingDataRaw
            severity, cvss, cvss_vector = self._parse_severity_and_cvss(self._determine_severity(ttp, atomic_data, command_output))
            finding_data_raw = {
                "title": self._build_title(ttp_id, atomic_data),
                "cvss": cvss_vector,
                "summary": atomic_data.get('description', 'No description available'),
                "description": self._build_description(ttp, atomic_data),
                "precondition": self._build_preconditions(atomic_data),
                "impact": self._build_impact(ttp, atomic_data),
                "recommendation": self._build_recommendations(ttp),
                "references": self._build_references(ttp, ttp_id),
                "affected_components": [hostname]
            }

            # Build the complete finding structure
            finding_raw_data = {
                "data": finding_data_raw,
                "status": "in-progress",
                "assignee": None,
                "order": None
            }

            return finding_raw_data

        except Exception as e:
            self.logger.error(f"Failed to build finding data for {ttp_id}: {e}")
            return {
                "data": {},
                "status": "in-progress",
                "assignee": None,
                "order": None
                }

    def update_navigator(self, ttp_id: str, output_code: int, comment: str):
        ttp = self.mitre_attack_data.get_object_by_attack_id(ttp_id, "attack-pattern")
        if ttp and hasattr(ttp, 'kill_chain_phases') and isinstance(ttp.kill_chain_phases, list):
            append_techniques_to_layer(ttp_id, ttp.kill_chain_phases, output_code, comment)

    def _build_title(self, ttp_id: str, atomic_data: Dict[str, Any]) -> str:
        name = atomic_data.get('name', 'Unknown Technique')
        guid = atomic_data.get('auto_generated_guid', '')
        if guid:
            return f"{ttp_id} - {name} ({guid})"
        return f"{ttp_id} - {name}"

    def _build_description(self, ttp: Any, atomic_data: Dict[str, Any]) -> str:
        parts = []

        # MITRE description
        if ttp and hasattr(ttp, 'description'):
            parts.append(f"**MITRE ATT&CK Description:**\n{ttp.description}")

        # Atomic test description
        atomic_desc = atomic_data.get('description', '')
        if atomic_desc:
            parts.append(f"**Atomic Test:**\n{atomic_desc}")

        # Execution details
        executor = atomic_data.get('executor', {})
        if executor:
            exec_details = []
            if executor.get('name'):
                exec_details.append("Executor: /bin/bash")
            if executor.get('elevation_required'):
                exec_details.append("Elevation Required: Yes")
            if executor.get('command'):
                exec_details.append(f"Command:\n ```bash \n {executor['command']} \n``` \n")

            if exec_details:
                parts.append("**Execution Details:**\n" + "\n".join(f"- {detail}" for detail in exec_details))
            if atomic_data.get('command_output_details'):
                parts.append(f"**Execution Output:**\n\n ```bash\n {atomic_data['command_output_details'][1]} \n```\n")
                parts.append(f"**Exit Code:** {atomic_data['command_output_details'][0]}")

        return "\n\n".join(parts) if parts else "No detailed description available."

    def _build_preconditions(self, atomic_data: Dict[str, Any]) -> str:
        preconditions = []

        # Supported platforms
        platforms = atomic_data.get('supported_platforms', [])
        if platforms:
            preconditions.append(f"**Platforms:** {', '.join(platforms)}")

        # Dependencies
        dependencies = atomic_data.get('dependencies', [])
        if dependencies:
            preconditions.append("**Dependencies:**")
            for dep in dependencies:
                if isinstance(dep, dict):
                    desc = dep.get('description', 'Dependency')
                    preconditions.append(f"- {desc}")
                    if dep.get('prereq_command'):
                        preconditions.append(f"  - Check: `{dep['prereq_command']}`")

        # Test command
        executor = atomic_data.get('executor', {})
        if executor.get('command'):
            preconditions.append(f"**Test Command:**\n```\n{executor['command']}\n```")

        return "\n".join(preconditions) if preconditions else "No specific preconditions."

    def _build_impact(self, ttp: Any, atomic_data: Dict[str, Any]) -> str:
        # make this to do by the AI
        base = "Successful execution of this technique could allow an attacker to "

        if not ttp:
            return base + "compromise system security."

        name = getattr(ttp, 'name', '').lower()
        desc = getattr(ttp, 'description', '').lower()

        if 'privilege' in name or 'elevation' in desc:
            return base + "escalate privileges and gain higher-level system access."
        elif 'persistence' in name or 'maintain' in desc:
            return base + "maintain persistent access to the compromised system."
        elif 'defense' in name or 'bypass' in desc:
            return base + "bypass security controls and evade detection."
        elif 'credential' in name or 'password' in desc:
            return base + "obtain user credentials and access additional systems."
        elif 'execution' in name or 'command' in desc:
            return base + "execute arbitrary commands on the target system."
        else:
            return base + "compromise system security and gain unauthorized access."

    def _determine_severity(self, ttp: Any, atomic_data: Dict[str, Any], command_output: str) -> str:
        # TODO define prompt in config
        system_propt = self.config.get("ai_models", {}).get("cvss_creator", {}).get("prompts", {}).get("system", "")
        data = {
            "ttp": ttp._inner,
            "atomic_data": atomic_data,
            "command_output": command_output
        }
        result = str(self.llm_service.get_llm_response(str(data)+f" This is the command output: {command_output}", system_propt).choices[0].message.content)
        print(result)
        return result

    def _build_recommendations(self, ttp: Any) -> str:
        if not ttp:
            return "Implement defense-in-depth security controls."

        try:
            tech_id = str(ttp.id) if hasattr(ttp, 'id') else ""
            mitigations = self.mitre_attack_data.get_mitigations_mitigating_technique(tech_id)

            if mitigations:
                mitigation = mitigations[0]
                mitigation_obj = mitigation.get("object") if hasattr(mitigation, "get") else getattr(mitigation, "object", None)
                if mitigation_obj:
                    return getattr(mitigation_obj, 'description', 'Implement appropriate mitigations.')
        except Exception:
            pass

        return "Implement appropriate security controls and monitoring."

    def _build_references(self, ttp: Any, ttp_id: str) -> list:
        refs = []

        # MITRE ATT&CK reference
        refs.append(f"https://attack.mitre.org/techniques/{ttp_id.replace('.','/')}")

        # External references from TTP
        if ttp and hasattr(ttp, 'external_references'):
            for ref in ttp.external_references:
                url = getattr(ref, 'url', None)
                if url not in refs:
                    refs.append(url)

        return refs

    def _parse_severity_and_cvss(self, text: str):
        severity_pattern = r"Severity:\s*(Informational|Low|Medium|High|Critical)"
        cvss_pattern = r"CVSS(?:\s+Base\s+Score)?:\s*([0-9]+(?:\.[0-9])?)"
        cvss_vector_pattern = r"CVSS Vector:\s*(\S+)"

        severity_match = re.search(severity_pattern, text, re.IGNORECASE)
        cvss_match = re.search(cvss_pattern, text)
        cvss_vector_match = re.search(cvss_vector_pattern, text)

        severity = severity_match.group(1) if severity_match else None
        cvss_score = float(cvss_match.group(1)) if cvss_match else None
        cvss_vector = cvss_vector_match.group(1) if cvss_vector_match else None

        return severity, cvss_score, cvss_vector
