# AI Secretary

A personal dashboard for Gmail, a task list, Google Calendar, and reply approval.

- Search or browse existing inbox messages. The app suggests tasks from the messages in the current inbox view and highlights the highest-priority suggestion.
- Add your own tasks or save email suggestions, then mark tasks done or reopen them.
- View the next seven days on your primary Google Calendar in Asia/Kolkata time. Use `APP_TIMEZONE` to change the display timezone.
- Generate a starter reply from an existing message. The app uses the subject and message text to select a reply template. Review the recipient, subject, and body, then edit, save, discard, or click **Approve & send**. Gmail receives a send request only when you use that button.

## Deploy to Render

1. Put this folder in a private Git repository accessible to Render.
2. In Google Cloud, enable the Gmail API and Google Calendar API. Configure your OAuth consent screen and create a **Web application** OAuth client. If the app is in Testing, add your Gmail account as a test user.
3. Open **New → Blueprint** in [Render](https://dashboard.render.com/) and select the repository containing `render.yaml`. Set `OWNER_EMAIL` to the single Google account allowed to connect. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in Render. Render generates `SECRET_KEY`.
4. Add the final Render URL followed by `/oauth/callback` to the Google client's **Authorized redirect URIs**. For example, use `https://your-service.onrender.com/oauth/callback`. Open the deployed dashboard and select **Connect Google**.
5. Confirm the inbox and calendar load. Create a draft from an email you want to reply to, then review it before approving any send.

The Blueprint uses a free web service. Its filesystem is temporary, so Render restarts and redeploys can clear sessions, tasks, and drafts. To retain them on Render, use a service that supports a persistent disk and set `DATABASE_PATH` to a file on the mounted disk, such as `/var/data/secretary.sqlite3`. The database contains Google tokens, task titles, and draft content. Keep it private.

[Render Blueprint setup](https://render.com/docs/infrastructure-as-code) · [Render free service limits](https://render.com/docs/free) · [Google OAuth setup](https://developers.google.com/identity/protocols/oauth2/web-server)

## Run locally

Install the dependencies with `python -m pip install -r requirements.txt`. Set the same three Google environment variables used on Render and add `http://localhost:5000/oauth/callback` as an authorized redirect URI. Run `python app.py` and open [http://localhost:5000](http://localhost:5000). You can try the task list locally before configuring Google.
