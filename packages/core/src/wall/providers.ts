// Phase 1.7 / 2.x: model-wall provider adapters — Cloudflare Workers AI
// (default), Ollama (local mode), ONNX (local encoders). Scaffold: interface
// only (docs/07). Spikes 0.2/0.3 pick the default path.

export interface WallProvider {
  readonly id: string;
  classify(text: string): Promise<WallClassification>;
}

export interface WallClassification {
  label: string;
  score: number;
}
