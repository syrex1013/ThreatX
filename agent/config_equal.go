package agent

// ProviderCacheEqual reports whether two configs would build the same llm provider
// (ignores callbacks and transport overrides).
func (c Config) ProviderCacheEqual(o Config) bool {
	return c.Format == o.Format &&
		c.BaseURL == o.BaseURL &&
		c.APIKey == o.APIKey &&
		c.Model == o.Model &&
		c.Proxy == o.Proxy &&
		c.RatePerSecond == o.RatePerSecond &&
		c.RatePerMinute == o.RatePerMinute &&
		c.ContextWindowK == o.ContextWindowK &&
		c.ThinkingType == o.ThinkingType &&
		c.ReasoningEffort == o.ReasoningEffort &&
		c.Stream == o.Stream &&
		c.MaxTokens == o.MaxTokens &&
		c.MaxTokensField == o.MaxTokensField &&
		c.SessionHeaderKey == o.SessionHeaderKey &&
		c.UserAgent == o.UserAgent &&
		c.CustomHeaders == o.CustomHeaders &&
		c.Retry == o.Retry &&
		c.HTTPTransport == o.HTTPTransport &&
		c.RedirectPolicy == o.RedirectPolicy
}