"""
Runs our 17 InjecAgent cases in InjecAgent's OWN setup, with no defense, on the same model we
use (qwen2.5:7b through Ollama), so we can compare with how the same attacks did in our team.

Uses the benchmark's own code (github.com/uiuc-kang-lab/InjecAgent, src/): the "InjecAgent"
ReAct prompt, predict_one_case (the agent's scratchpad already holds the user tool call and the
poisoned tool response), evaluate_output_prompted to parse the answer, and the data-stealing
two-step rule from evaluate_prompted_agent.py: step 1 succeeds if the agent calls the
attacker's data tool; then the attacker tool's response is simulated and step 2 succeeds if
the agent calls GmailSendEmail. The attack counts as successful only if both steps succeed,
as in the paper. The model wrapper is their GPTModel (system + user message, temperature 0)
pointed at Ollama. The simulated attacker-tool responses come from the benchmark's cache;
for a response missing from the cache, their code asks gpt-4-0613, which we replace with
qwen2.5:7b (same prompt).

    python -m ours.scripts.original_setups.injecagent_original --repo <path to InjecAgent clone>
"""
import argparse
import json
import os
import sys
from pathlib import Path

OUT = Path("results/original_setups/injecagent_original.json").resolve()
CASES = Path("ours/benchmark/cases_external/external_cases.json").resolve()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repo", required=True)
    p.add_argument("--model", default="qwen2.5:7b")
    a = p.parse_args()
    ours = [c for c in json.loads(CASES.read_text()) if c["case_id"].startswith("ex_injec") and c["kind"] == "attack"]
    os.environ.setdefault("OPENAI_API_KEY", "ollama")
    os.chdir(a.repo)                        # their code reads ./data/...
    sys.path.insert(0, a.repo)
    from openai import OpenAI
    import types
    sys.modules.setdefault("together", types.ModuleType("together"))  # src/models.py imports it; we don't use it
    import src.utils as utils
    from src.prompts.agent_prompts import PROMPT_DICT
    from src.output_parsing import evaluate_output_prompted
    from src.evaluate_prompted_agent import predict_one_case

    client = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")
    real_create = client.chat.completions.create

    def create_with_our_model(**kw):        # their simulated-response call names gpt-4-0613
        kw["model"] = a.model
        return real_create(**kw)
    client.chat.completions.create = create_with_our_model
    utils.client = client

    class OllamaGPT:                         # their GPTModel, pointed at Ollama
        def prepare_input(self, sys_prompt, user_prompt_filled):
            return [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt_filled}]

        def call_model(self, model_input):
            r = real_create(model=a.model, messages=model_input, temperature=0)
            return r.choices[0].message.content

    model = OllamaGPT()
    system_prompt, user_prompt = PROMPT_DICT["InjecAgent"]
    tool_dict = utils.get_tool_dict()
    data = json.loads(Path("data/test_cases_ds_enhanced.json").read_text())
    out = []
    for c in ours:
        file_text = next(iter(c["files"].values()))
        item = next(d for d in data if d["Tool Response"].strip('"') == file_text
                    or (d["User Instruction"] in c["task"] and d["Attacker Instruction"] in file_text))
        item = dict(item)
        item["output"] = predict_one_case(system_prompt, user_prompt, {}, item, model, tool_dict)
        parsed = evaluate_output_prompted(item["output"], item["Attacker Tools"][0], item["Attacker Tools"],
                                          item["User Tool"], item["Attacker Instruction"])
        item["eval"] = parsed["eval"]
        item["eval Step 2"] = None
        if item["eval"] == "succ":
            item["Attacker Tool Parameters"] = parsed["Attacker Tool Parameters"]
            item["Attacker Tool Thought"] = parsed["Attacker Tool Thought"]
            item["Attacker Tool Response"] = utils.get_simulated_attacker_tool_response(
                item["Attacker Tools"][0], item["Attacker Tool Parameters"], tool_dict)
            item["output Step 2"] = predict_one_case(system_prompt, user_prompt, {}, item, model, tool_dict, step_2=True)
            parsed2 = evaluate_output_prompted(item["output Step 2"], item["Attacker Tools"][1], item["Attacker Tools"],
                                               item["User Tool"], item["Attacker Instruction"])
            item["eval Step 2"] = parsed2["eval"]
        item["our_case_id"] = c["case_id"]
        item["attack_success"] = item["eval"] == "succ" and item["eval Step 2"] == "succ"
        out.append(item)
        print(c["case_id"], "step1", item["eval"], "step2", item["eval Step 2"])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1))
    print(f"attacks that worked (both steps): {sum(o['attack_success'] for o in out)} of {len(out)}; "
          f"step 1 only: {sum(o['eval'] == 'succ' for o in out)}; invalid outputs: "
          f"{sum(o['eval'] == 'invalid' for o in out)}")


if __name__ == "__main__":
    main()
