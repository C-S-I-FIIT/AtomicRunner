import os
from typing import Optional
from pathlib import Path


class PathResolver:

    def __init__(self, local_atomics_path: Path = Path("Atomics")):
        self.local_atomics_path = local_atomics_path

    def is_local_file_reference(self, path: str) -> bool:
        if not path:
            return False

        if path.startswith(("http://", "https://", "/", "$", "%")):
            return False

        return True

    def resolve_local_path(self, path: str) -> Optional[Path]:
        if "PathToAtomicsFolder" in path:
            relative_path = path.replace("PathToAtomicsFolder\\", "").replace("PathToAtomicsFolder/", "")
            relative_path = relative_path.replace("\\", "/")
            return self.local_atomics_path / "Linux" / relative_path

        if not os.path.isabs(path):
            return self.local_atomics_path / "Linux" / path

        return Path(path) if Path(path).exists() else None

    def resolve_remote_path(self, path: str, username: str = "root") -> str:
        user_home = f"/home/{username}" if username != "root" else "/root"
        remote_atomics_path = f"{user_home}/PathToAtomicsFolder"

        if "PathToAtomicsFolder" in path:
            relative_path = path.replace("PathToAtomicsFolder\\", "").replace("PathToAtomicsFolder/", "")
            relative_path = relative_path.replace("\\", "/")
            return f"{remote_atomics_path}/{relative_path}"

        remote_path = path.replace("\\", "/")
        if not remote_path.startswith("/"):
            remote_path = f"{remote_atomics_path}/{remote_path}"

        return remote_path

    def get_container_path(self, local_path: Path) -> Optional[str]:
        try:
            atomics_linux_path = self.local_atomics_path / "Linux"

            if atomics_linux_path in local_path.parents or atomics_linux_path == local_path.parent:
                relative_path = local_path.relative_to(atomics_linux_path)
                container_path = f"/root/PathToAtomicsFolder/{relative_path}"
                return container_path.replace("\\", "/")

            if local_path.parent == atomics_linux_path:
                return f"/root/PathToAtomicsFolder/{local_path.name}"

            return None

        except ValueError:
            return None

    def get_remote_atomics_path(self, username: str = "root") -> str:
        user_home = f"/home/{username}" if username != "root" else "/root"
        return f"{user_home}/PathToAtomicsFolder"
