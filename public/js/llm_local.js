// badge shim (robust to string or array)
export function llmInfo(){
  let m = (window.WebLLMConfig && (window.WebLLMConfig.demoModelNames || window.WebLLMConfig.demoModelName)) || 'Qwen3Guard-Gen-4B';
  if (Array.isArray(m)) m = m.join(', ');
  return { model: m };
}
export async function initLLMBadge(){ return true; }

