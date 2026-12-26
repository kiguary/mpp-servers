import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// Configuração só de testes locais (workerd/Miniflare). Não afeta o deploy.
export default defineConfig({
  plugins: [
    cloudflareTest({
      remoteBindings: false,
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        // Valores dummy apenas para testes: nunca usar segredos reais aqui.
        bindings: {
          MPP_SECRET_KEY: "vitest-dummy-mpp-secret-key-not-for-production",
          MPP_RECIPIENT: "0x000000000000000000000000000000000000dEaD",
        },
      },
    }),
  ],
  test: {
    include: ["test/**/*.test.ts"],
  },
});
