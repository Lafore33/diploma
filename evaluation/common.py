import json
import time
import tomllib
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv()
from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI

from evaluation.models import Answer

ROOT = Path(__file__).resolve().parent.parent
CONFIG = tomllib.loads((ROOT / 'evaluation' / 'config.toml').read_text())
RESULTS_DIR = ROOT / CONFIG['comparison']['results_dir'] / CONFIG['questions']['split']

AFFECTED_DEFINITION = """An application is AFFECTED by an advisory if it contains a package version the advisory affects,
  either directly or through any chain of dependencies. A vulnerable dependency, at any depth,
  makes the application affected."""

DOMAIN_RULES = f"""IMPORTANT INSTRUCTIONS:
- {AFFECTED_DEFINITION}
- Only the information provided to you counts. It may be incomplete: if it does not show a dependency
  or an affected package, that does not mean it does not exist. In that case say that the answer
  cannot be determined from the information provided, and leave the corresponding field empty (null)
  instead of answering "no" or giving an empty list.
- Answer "no" (affected = false) only if the information provided shows it, for example that the
  application contains a different version of the package than the one the advisory affects.
- Write package versions as name@version, e.g. example-package@1.2.0."""


def latest_run_dir() -> Path:
    """The folder of the newest generate_answers.py run, by its start time."""
    return max(RESULTS_DIR.glob('*/meta.json'), key=lambda p: json.loads(p.read_text())['started']).parent


def load_questions() -> list[dict]:
    settings = CONFIG['questions']
    questions = map(json.loads, (ROOT / settings['path']).open())
    return [q for q in questions if settings['split'] in ('all', q['split'])]


class RAGSystem:
    name: str
    intro: str
    context_label: str
    extra_fields: tuple[str, ...] = ()

    def __init__(self):
        self.config = CONFIG
        self.llm = ChatOpenAI(model=CONFIG['llm']['model'], temperature=CONFIG['llm']['temperature'],
                              reasoning_effort=CONFIG['llm'].get('reasoning_effort'),
                              use_responses_api=False)  # LangChain would switch APIs for gpt-6 models
        prompt = ChatPromptTemplate.from_messages([
            ('system', f"{self.intro}\n\n{DOMAIN_RULES}\n\n{self.context_label}:\n{{context}}"),
            ('human', '{question}'),
        ])
        self.answer_chain = prompt | self.llm.with_structured_output(Answer, method='function_calling',
                                                                     include_raw=True)

    def retrieve(self, question: str) -> dict[str, Any]:
        raise NotImplementedError

    def query(self, question: str) -> dict[str, Any]:
        start = time.time()
        result = {'question': question, 'answer': None, 'prediction': None, 'source_type': self.name,
                  **dict.fromkeys(self.extra_fields), 'retrieved_context_ids': [], 'retrieved_contexts': [],
                  'input_tokens': 0, 'output_tokens': 0, 'llm_calls': 0, 'execution_time': None,
                  'retrieval_time': None, 'generation_time': None, 'success': False, 'error': None}
        try:
            retrieved = self.retrieve(question)
            result['retrieval_time'] = time.time() - start
            context, retrieval_usage = retrieved.pop('context'), retrieved.pop('usage', {})
            retrieval_calls = retrieved.pop('llm_calls', 0)

            out = self.answer_chain.invoke({'context': context, 'question': question})
            result['generation_time'] = time.time() - start - result['retrieval_time']
            answer, usage = out['parsed'], out['raw'].usage_metadata or {}

            result.update(retrieved,
                          answer=answer.response if answer else None,
                          prediction=answer.model_dump(exclude={'response'}) if answer else None,
                          input_tokens=retrieval_usage.get('input_tokens', 0) + usage.get('input_tokens', 0),
                          output_tokens=retrieval_usage.get('output_tokens', 0) + usage.get('output_tokens', 0),
                          llm_calls=retrieval_calls + 1,
                          success=answer is not None,
                          error=None if answer else f"could not parse the answer: {out.get('parsing_error')}")
        except Exception as e:
            result['error'] = str(e)
        result['execution_time'] = time.time() - start
        return result
