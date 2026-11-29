package collect

import "strings"

type provider struct {
	Suffix   string
	Name     string
	Takeover bool // a dangling CNAME to this provider is commonly takeover-prone
}

var providers = []provider{
	{"github.io", "GitHub Pages", true},
	{"herokuapp.com", "Heroku", true},
	{"herokudns.com", "Heroku", true},
	{"azurewebsites.net", "Azure App Service", true},
	{"cloudapp.net", "Azure Cloud Service", true},
	{"cloudapp.azure.com", "Azure VM", true},
	{"trafficmanager.net", "Azure Traffic Manager", true},
	{"blob.core.windows.net", "Azure Blob Storage", true},
	{"azureedge.net", "Azure CDN", true},
	{"s3.amazonaws.com", "AWS S3", true},
	{"amazonaws.com", "AWS", false},
	{"elasticbeanstalk.com", "AWS Elastic Beanstalk", true},
	{"cloudfront.net", "AWS CloudFront", true},
	{"fastly.net", "Fastly", true},
	{"pantheonsite.io", "Pantheon", true},
	{"wordpress.com", "WordPress.com", true},
	{"ghost.io", "Ghost", true},
	{"surge.sh", "Surge", true},
	{"netlify.app", "Netlify", true},
	{"netlify.com", "Netlify", true},
	{"vercel.app", "Vercel", false},
	{"vercel-dns.com", "Vercel", false},
	{"pages.dev", "Cloudflare Pages", false},
	{"bitbucket.io", "Bitbucket Pages", true},
	{"readme.io", "ReadMe", true},
	{"statuspage.io", "Atlassian Statuspage", true},
	{"zendesk.com", "Zendesk", true},
	{"helpscoutdocs.com", "Help Scout", true},
	{"myshopify.com", "Shopify", true},
	{"shopify.com", "Shopify", true},
	{"unbouncepages.com", "Unbounce", true},
	{"webflow.io", "Webflow", true},
	{"tumblr.com", "Tumblr", true},
	{"cargocollective.com", "Cargo", true},
	{"uservoice.com", "UserVoice", true},
	{"wpengine.com", "WP Engine", false},
	{"readthedocs.io", "Read the Docs", false},
	{"gitbook.io", "GitBook", false},
	{"cloudflare.net", "Cloudflare", false},
	{"akamaiedge.net", "Akamai", false},
	{"edgekey.net", "Akamai", false},
	{"mailgun.org", "Mailgun", false},
	{"sendgrid.net", "SendGrid", false},
}

// ProviderForCNAME identifies the hosting/SaaS provider a CNAME points to.
func ProviderForCNAME(target string) (name string, takeover bool, ok bool) {
	t := strings.TrimSuffix(strings.ToLower(target), ".")
	for _, p := range providers {
		if t == p.Suffix || strings.HasSuffix(t, "."+p.Suffix) {
			return p.Name, p.Takeover, true
		}
	}
	return "", false, false
}

var txtServices = []struct{ Prefix, Name string }{
	{"google-site-verification=", "Google (Workspace / Search Console)"},
	{"ms=", "Microsoft 365"},
	{"office365", "Microsoft 365"},
	{"atlassian-domain-verification=", "Atlassian"},
	{"facebook-domain-verification=", "Meta / Facebook"},
	{"docusign=", "DocuSign"},
	{"stripe-verification=", "Stripe"},
	{"zoho-verification=", "Zoho"},
	{"apple-domain-verification=", "Apple"},
	{"adobe-idp-site-verification=", "Adobe"},
	{"slack-domain-verification=", "Slack"},
	{"zoom-domain-verification=", "Zoom"},
	{"hubspot-developer-verification=", "HubSpot"},
	{"mandrill_verify.", "Mandrill / Mailchimp"},
	{"openai-domain-verification=", "OpenAI"},
	{"amazonses:", "Amazon SES"},
	{"dropbox-domain-verification=", "Dropbox"},
	{"cisco-ci-domain-verification=", "Cisco"},
	{"github-verification=", "GitHub"},
	{"mongodb-site-verification=", "MongoDB"},
}

var mxServices = []struct{ Contains, Name string }{
	{"google.com", "Google Workspace mail"},
	{"googlemail.com", "Google Workspace mail"},
	{"protection.outlook.com", "Microsoft 365 mail"},
	{"mimecast.com", "Mimecast"},
	{"mimecast-offshore.com", "Mimecast"},
	{"pphosted.com", "Proofpoint"},
	{"ppe-hosted.com", "Proofpoint"},
	{"zoho.com", "Zoho Mail"},
	{"zoho.eu", "Zoho Mail"},
	{"zoho.in", "Zoho Mail"},
	{"protonmail.ch", "Proton Mail"},
	{"mailgun.org", "Mailgun"},
	{"secureserver.net", "GoDaddy mail"},
	{"yahoodns.net", "Yahoo mail"},
	{"messagelabs.com", "Symantec Email Security"},
	{"barracudanetworks.com", "Barracuda"},
	{"icloud.com", "iCloud mail"},
	{"fastmail.com", "Fastmail"},
}

// ServicesFrom derives third-party services from apex TXT and MX records.
func ServicesFrom(txt, mx []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, t := range txt {
		lt := strings.ToLower(t)
		for _, s := range txtServices {
			if strings.HasPrefix(lt, s.Prefix) {
				add(s.Name)
			}
		}
	}
	for _, m := range mx {
		lm := strings.ToLower(m)
		host := lm
		if f := strings.Fields(lm); len(f) > 0 {
			host = strings.TrimSuffix(f[len(f)-1], ".")
		}
		for _, s := range mxServices {
			// the provider must own the DOMAIN SUFFIX: "evilgoogle.com" and
			// "google.com.attacker.net" must not be credited to Google
			if host == s.Contains || strings.HasSuffix(host, "."+s.Contains) {
				add(s.Name)
			}
		}
	}
	return out
}
