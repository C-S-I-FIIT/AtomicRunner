from openai import OpenAI
import os

class LlmService:
    def __init__(self, model: str) -> None:
        self.client: OpenAI
        self.model: str = model
        self._base_url = os.environ.get("LLM_BASE_URL", "http://localhost:11434") + "/v1/"
        self._api_key = os.environ.get("LLM_API_KEY")
        self.__create_client()

    def __create_client(self):
        print(self._base_url)
        self.client = OpenAI(base_url=self._base_url, api_key=self._api_key)

    def get_llm_response(self, token_input: str, service_input: str = ""):
        if service_input == "":
            return self.client.chat.completions.create(
                model=self.model, messages=[
                    {"role": "system", "content": "You are a cybersecurity expert specializing in report enrichment and writing"},
                    {"role": "user", "content": token_input}
                ]
            )
        return self.client.chat.completions.create(
                model=self.model, messages=[
                    {"role": "system", "content": service_input},
                    {"role": "user", "content": token_input}
                ]
            )

    def get_target_system_info(self, system_info):
        return self.client.chat.completions.create(
                model=self.model, messages=[
                    {"role": "system", "content": "You are a security analysis assistant that classifies a Linux endpoint as web_server, backup_server, user_machine, or minimal_system based only on provided system information (processes, packages, services, scheduled tasks); output exactly one label and nothing else"},
                    {"role": "user", "content": str(system_info["processes"])}
                ]
            )
    def generate_impact(self, token_input: str):
        return self.client.chat.completions.create(
                model=self.model, messages=[
                    {"role": "system", "content": "You are a cybersecurity expert specializing in report enrichment and writing"},
                    {"role": "user", "content": token_input}
                ]
            )
