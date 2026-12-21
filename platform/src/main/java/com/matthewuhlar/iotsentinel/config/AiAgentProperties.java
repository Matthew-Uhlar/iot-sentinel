package com.matthewuhlar.iotsentinel.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app.ai")
public class AiAgentProperties {

    /**
     * Active LLM provider: "mock" (offline deterministic tool-using agent for demo/tests),
     * "anthropic" (Claude API) or "azure-openai" (Azure OpenAI).
     */
    private String provider = "mock";
    private String anthropicApiKey = "";
    private String anthropicModel = "claude-3-5-haiku-latest";
    private String azureOpenaiEndpoint = "";
    private String azureOpenaiApiKey = "";
    private String azureOpenaiDeployment = "gpt-4o-mini";
    private int maxSteps = 10;
    private int maxTokensPerRun = 8000;
    private int dailyTokenBudget = 50000;
    private boolean nvdLiveEnabled = false;
    private String nvdApiKey = "";
    private int nvdCacheMinutes = 360;

    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getAnthropicApiKey() { return anthropicApiKey; }
    public void setAnthropicApiKey(String anthropicApiKey) { this.anthropicApiKey = anthropicApiKey; }
    public String getAnthropicModel() { return anthropicModel; }
    public void setAnthropicModel(String anthropicModel) { this.anthropicModel = anthropicModel; }
    public String getAzureOpenaiEndpoint() { return azureOpenaiEndpoint; }
    public void setAzureOpenaiEndpoint(String azureOpenaiEndpoint) { this.azureOpenaiEndpoint = azureOpenaiEndpoint; }
    public String getAzureOpenaiApiKey() { return azureOpenaiApiKey; }
    public void setAzureOpenaiApiKey(String azureOpenaiApiKey) { this.azureOpenaiApiKey = azureOpenaiApiKey; }
    public String getAzureOpenaiDeployment() { return azureOpenaiDeployment; }
    public void setAzureOpenaiDeployment(String azureOpenaiDeployment) { this.azureOpenaiDeployment = azureOpenaiDeployment; }
    public int getMaxSteps() { return maxSteps; }
    public void setMaxSteps(int maxSteps) { this.maxSteps = maxSteps; }
    public int getMaxTokensPerRun() { return maxTokensPerRun; }
    public void setMaxTokensPerRun(int maxTokensPerRun) { this.maxTokensPerRun = maxTokensPerRun; }
    public int getDailyTokenBudget() { return dailyTokenBudget; }
    public void setDailyTokenBudget(int dailyTokenBudget) { this.dailyTokenBudget = dailyTokenBudget; }
    public boolean isNvdLiveEnabled() { return nvdLiveEnabled; }
    public void setNvdLiveEnabled(boolean nvdLiveEnabled) { this.nvdLiveEnabled = nvdLiveEnabled; }
    public String getNvdApiKey() { return nvdApiKey; }
    public void setNvdApiKey(String nvdApiKey) { this.nvdApiKey = nvdApiKey; }
    public int getNvdCacheMinutes() { return nvdCacheMinutes; }
    public void setNvdCacheMinutes(int nvdCacheMinutes) { this.nvdCacheMinutes = nvdCacheMinutes; }
}
