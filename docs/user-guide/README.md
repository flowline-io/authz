# Administrator Guide

1. **Create a Provider**: Admin console → Service templates, and fill in base_url in origin form.
2. **Create an App / Connection**: On the application page you can "Start OAuth authorization"; on the connection page you can "Force refresh". Secrets are never echoed back.
3. **Account pools and project authorization**: Create a Pool, create a Project (the X-Project-Token and the webhook signing secret are shown only once), and add bindings and subscriptions.
4. **Access control rules**: Matched by priority in ascending order; if no rule matches, the default is deny. Use the policy simulation tester to verify.
5. **Passkey enrollment**: Personal security center → Enroll a new Passkey.
6. **Webhook replay**: In the event center, click "Replay" on dead/failed events.
