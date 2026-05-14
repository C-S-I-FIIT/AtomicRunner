from typing import List, Dict, Any, Tuple
from collections import defaultdict

import numpy as np
import pandas as pd
import random
import math
import os
import csv


class AttackSelectorService:
    def __init__(self, csv_file_path: str = "", endpoint_type: str = "", results_path: str = ""):
        self.csv_file_path = csv_file_path
        self.endpoint_type = endpoint_type
        self.results_path = results_path
        self.attack_scores_update_holder = defaultdict()
        self.last_round = 0
        self.procedure_results = {}
        self.technique_stats = defaultdict(self._init_techniques)
        # self._load_structure_only()


    def _init_stats(self):
        return {"successes": 0.0, "failures": 0.0, "attempts": 0, "total_reward": 0.0, "mean_reward": 0.0}

    def _init_procedure_stats(self):
        return {"successes": 0, "failures": 0, "attempts": 0, "total_reward": 0.0, "mean_reward": 0.0}

    def _init_techniques(self):
        return {"stats": self._init_stats(), "procedures": defaultdict(self._init_procedure_stats)}

    def save_learning_results(self, t, technique, guid, algorithm, reward, theta_i, successes, failures, attempts):
        file_exists = os.path.exists(f'./resources/alg_weights/{self.results_path}.csv') #

        with open(f'./resources/alg_weights/{self.results_path}.csv', 'a', newline='') as file:
            writer = csv.writer(file)
            # Only write header if file doesn't exist (first time)
            if not file_exists:
                writer.writerow(["Timestamp", "Technique", "GUID", "Algorithm", "Reward", "Theta_i", "successes", "failures", "attempts"])
            writer.writerow([t, technique, guid, algorithm, reward, theta_i, successes, failures, attempts])

    def _recompute_technique_stats(self):
        for technique_id, content in self.technique_stats.items():
            agg = content["stats"]
            # Reset to zeros but keep as floats for technique-level
            agg["successes"] = 0.0
            agg["failures"] = 0.0
            agg["attempts"] = 0
            agg["total_reward"] = 0.0
            agg["mean_reward"] = 0.0

            # Aggregate from all procedures belonging to this technique
            for _, s in self.technique_stats[technique_id]["procedures"].items():
                agg["successes"] += s["successes"]
                agg["failures"] += s["failures"]
                agg["attempts"] += s["attempts"]
                agg["total_reward"] += s["total_reward"]

            # Compute overall mean reward (success rate) for the technique
            if agg["attempts"] > 0:
                agg["mean_reward"] = agg["total_reward"] / agg["attempts"]

    def _load_structure_only(self):
        try:
            with open(self.csv_file_path, 'r', encoding='utf-8') as file:
                reader = csv.DictReader(file)
                for row in reader:
                    test_name = row.get("Test Name")
                    guid = row.get("GUID")
                    exit_code = row.get("Exit Code")

                    attack_technique = test_name if test_name and test_name != "Test Name" else None
                    attack_procedure = guid if guid and guid != "GUID" else None

                    if attack_technique and attack_technique != "Test Name" and attack_procedure and attack_procedure != "GUID" and exit_code:
                        try:
                            exit_code = int(exit_code)

                            # Store actual exit code for simulation (ground truth)
                            if attack_procedure not in self.procedure_results:
                                self.procedure_results[attack_procedure] = []
                            self.procedure_results[attack_procedure] = exit_code

                        except ValueError:
                            continue
        except FileNotFoundError:
            print(f"[WARNING] CSV file {self.csv_file_path} not found. Starting with empty structure.")

    def load_weights_for_algorithm(self, algorithm: str, endpoint_type: str,
                               weights_dir: str = "./resources/alg_weights") -> bool:


        filepath = os.path.join(weights_dir, f"{endpoint_type}.csv")

        if not os.path.exists(filepath):
            print(f"⚠ No weights file found: {filepath}")
            return False

        try:
            # Load CSV with pandas for easier handling
            df = pd.read_csv(filepath)

            # Filter for specific algorithm
            algo_df = df[df['Algorithm'] == algorithm].copy()

            if len(algo_df) == 0:
                print(f"⚠ No data found for algorithm '{algorithm}' in {filepath}")
                return False

            # Get the final state for each (Technique, GUID)
            # Group by Technique and GUID, take the last row (latest timestamp)
            final_states = algo_df.groupby(['Technique', 'GUID']).last().reset_index()

            loaded_count = 0

            # Load each procedure's final state
            for _, row in final_states.iterrows():
                technique = row['Technique']
                guid = row['GUID']
                self.last_round = row['Timestamp'] if row['Timestamp'] > self.last_round else self.last_round

                # Load stats into procedure
                proc_stats = self.technique_stats[technique]["procedures"][guid]
                proc_stats['successes'] = int(float(row['successes']))
                proc_stats['failures'] = int(float(row['failures']))
                proc_stats['attempts'] = int(float(row['attempts']))

                # Calculate total_reward and mean_reward from successes/attempts
                if proc_stats['attempts'] > 0:
                    proc_stats['mean_reward'] = proc_stats['successes'] / proc_stats['attempts']
                    proc_stats['total_reward'] = float(proc_stats['successes'])
                else:
                    proc_stats['mean_reward'] = 0.0
                    proc_stats['total_reward'] = 0.0

                loaded_count += 1

            # Recompute technique-level stats from loaded procedures
            self._recompute_technique_stats()

            print(f"✓ Loaded {loaded_count} procedure weights for {algorithm} on {endpoint_type}")
            print(f"  Techniques covered: {len(final_states['Technique'].unique())}")
            return True

        except Exception as e:
            print(f"❌ Error loading weights: {e}")
            import traceback
            traceback.print_exc()
            return False


    def thompson_sampling_techniques(self, attack_batch: dict, n_select: int = 0, run: int = 0) -> List[str]:
        if not n_select:
            n_select = len(attack_batch)

        attack_scores = []
        for attack in attack_batch.keys():
            stats = self.technique_stats[attack]["stats"]

            # Si = successes, Fi = failures (aggregated across all procedures)
            Si = stats["successes"]
            Fi = stats["failures"]

            # Generate θi(t) from Beta(Si + 1, Fi + 1) distribution
            theta_i = np.random.beta(Si + 1, Fi + 1)
            attack_scores.append((attack, theta_i))

        # Select techniques with highest θi(t) values
        attack_scores.sort(key=lambda x: x[1], reverse=True)
        selected_attacks = [attack for attack, _ in attack_scores[:n_select]]
        self.attack_scores_update_holder = attack_scores

        return selected_attacks

    def ucb_algorithm(self, attack_batch: dict, n_select: int = 0, confidence: float = 2.0, run: int = 0) -> List[str]:
        if not n_select:
            n_select = len(attack_batch)

        # Calculate total attempts across all techniques for time step t
        t = 0
        for attack in attack_batch.keys():
            t += self.technique_stats[attack]["stats"]["attempts"]
        t = max(t, 1)  # Ensure t >= 1 for log

        attack_scores = []

        for attack in attack_batch.keys():
            stats = self.technique_stats[attack]["stats"]
            ns_i = stats["attempts"]

            if ns_i == 0:
                ucb_score = float('inf')
            else:
                means_i = stats["mean_reward"]
                exploration_bonus = math.sqrt((confidence * math.log(t)) / ns_i)
                ucb_score = means_i + exploration_bonus

            attack_scores.append((attack, ucb_score))

        # Select techniques with highest UCB values
        attack_scores.sort(key=lambda x: x[1], reverse=True)
        self.attack_scores_update_holder = attack_scores
        selected_attacks = [attack for attack, _ in attack_scores[:n_select]]

        return selected_attacks

    def random_selection(self, attack_batch:dict, n_select: int = 0, run: int = 0) -> List[str]:
        if not n_select:
            n_select = len(attack_batch)

        n_select = min(n_select, len(attack_batch))
        selected_attacks = random.sample(list(attack_batch.keys()), n_select)
        attack_scores = [(attack, -1.0) for attack in selected_attacks]
        self.attack_scores_update_holder = attack_scores

        return selected_attacks

    def select_attacks_from_batch(self, attack_batch: dict, algorithm: str = "thompson_sampling", n_select: int = 0):
        if not attack_batch:
            return []

        filtered_attacks = attack_batch
        self.last_round+=1

        if algorithm.lower() == "thompson_sampling":
            return self.thompson_sampling_techniques(filtered_attacks, n_select, run=int(self.last_round))
        elif algorithm.lower() == "ucb":
            confidence = 2.0
            return self.ucb_algorithm(filtered_attacks, n_select, confidence, run=int(self.last_round))
        elif algorithm.lower() == "random":
            return self.random_selection(filtered_attacks, n_select, run=int(self.last_round))
        else:
            raise ValueError(f"Unknown algorithm: {algorithm}. Use 'thompson_sampling', 'ucb', or 'random'")

    def update_attack_result(self, technique_name: str, procedure_guid: str, exit_code: int):
        reward = 1.0 if exit_code == 0 else 0.0

        # Update procedure-level stats
        proc_stats = self.technique_stats[technique_name]["procedures"][procedure_guid]
        proc_stats["attempts"] += 1
        proc_stats["total_reward"] += reward

        if reward > 0:
            proc_stats["successes"] += 1
        else:
            proc_stats["failures"] += 1

        if proc_stats["attempts"] > 0:
            proc_stats["mean_reward"] = proc_stats["total_reward"] / proc_stats["attempts"]

        # Recompute technique-level stats based on updated procedures
        self._recompute_technique_stats()

    def get_attack_statistics(self, attack_name: str = str()) -> Dict[str, Any]:
        if attack_name != str():
            stats = self.technique_stats[attack_name]["stats"]
            return {
                "attack_name": attack_name,
                "attempts": stats["attempts"],
                "successes": stats["successes"],
                "failures": stats["failures"],
                "success_rate": stats["mean_reward"],
                "average_reward": stats["mean_reward"]
            }
        else:
            return {
                attack: {
                    "attempts": content["stats"]["attempts"],
                    "successes": content["stats"]["successes"],
                    "failures": content["stats"]["failures"],
                    "success_rate": content["stats"]["mean_reward"],
                    "average_reward": content["stats"]["mean_reward"]
                }
                for attack, content in self.technique_stats.items()
            }

    def reset_statistics(self):
        self.technique_stats.clear()
        self.technique_stats = defaultdict(self._init_techniques)


    def update_alg_stats(self, selected_attacks, algorithm_name: str, procedures: dict) -> None:
        for attack in selected_attacks:
            score_value = next(score for atk, score in self.attack_scores_update_holder if atk == attack)

            # For UCB, handle infinite scores in logging
            if algorithm_name == "ucb":
                score_value = 999999.0 if math.isinf(score_value) else score_value

            if not procedures:
                return

            # Execute all procedures and calculate average success rate
            procedure_outcomes = {}
            num_successful_procs = 0

            for proc_guid in procedures[attack]:
                # Get actual exit code from historical results
                if proc_guid in self.procedure_results:
                        proc_exit_code = self.procedure_results[proc_guid]
                else:
                    # No historical data - use uniform random (50% success rate as prior)
                    # This represents complete uncertainty about the procedure
                    proc_exit_code = 0 if random.random() < 0.5 else 1
                procedure_outcomes[proc_guid] = proc_exit_code

                if proc_exit_code == 0:
                    num_successful_procs += 1

                # Log individual procedure result (convert exit code to binary reward)
                reward = 1 if proc_exit_code == 0 else 0
                self.save_learning_results(self.last_round, attack, proc_guid, algorithm_name, reward, score_value,
                                        self.technique_stats[attack]["stats"]["successes"],
                                        self.technique_stats[attack]["stats"]["failures"],
                                        self.technique_stats[attack]["stats"]["attempts"])

            # Calculate technique success as average success rate of all procedures
            technique_success_rate = num_successful_procs / len(procedures[attack]) if len(procedures[attack]) > 0 else 0.0

            # Update technique-level stats with fractional success/failure
            tech_stats = self.technique_stats[attack]["stats"]
            tech_stats["attempts"] += 1
            tech_stats["successes"] += technique_success_rate
            tech_stats["failures"] += (1.0 - technique_success_rate)
            if tech_stats["failures"] < 0:
                print(technique_success_rate)
            tech_stats["total_reward"] += technique_success_rate

            if tech_stats["attempts"] > 0:
                tech_stats["mean_reward"] = tech_stats["total_reward"] / tech_stats["attempts"]
