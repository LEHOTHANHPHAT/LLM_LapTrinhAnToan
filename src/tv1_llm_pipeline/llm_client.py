import os
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()


class LLMClient:
    def __init__(self, model_name: str | None = None, use_env_model: bool = True):
        # use_env_model=True: LLM_MODEL trong .env được ưu tiên (đổi nhanh model sinh code).
        # use_env_model=False: luôn dùng model_name truyền vào (vd. teacher/judge GPT-4o),
        # tránh lỗi LLM_MODEL ghi đè teacher trong chế độ 'explained'.
        env_model = os.getenv("LLM_MODEL") if use_env_model else None
        self.model_name = (env_model or model_name or "gpt-4o-mini").strip()
        self.api_key = (os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
        self.base_url = (os.getenv("LLM_BASE_URL") or "").strip() or None

        if not self.api_key:
            raise ValueError("Thiếu LLM_API_KEY hoặc OPENAI_API_KEY trong .env")

        self.client = OpenAI(api_key=self.api_key, base_url=self.base_url)
        print(f"LLM Client: {self.model_name} | base_url={self.base_url or 'OpenAI default'}")

    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        response = self.client.chat.completions.create(
            model=self.model_name,
            messages=messages,
            temperature=temperature,
            max_tokens=4096,
        )
        return response.choices[0].message.content or ""
    
    def generate_code(
        self,
        prompt_text: str,
        system_prompt: str = "You are a professional Python developer. Return pure Python code without additional text.",
        temperature: float = 0.0,
    ) -> str:
        response = self.client.chat.completions.create(
            model=self.model_name,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt_text},
            ],
            temperature=temperature,
            max_tokens=4096,
        )
        return response.choices[0].message.content or ""


if __name__ == "__main__":
    llm = LLMClient()
    print(
        llm.generate_code(
            "Viết một hàm Python đọc nội dung từ file văn bản và trả về chuỗi nội dung đó."
        )
    )