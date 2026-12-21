package app.secapper.mobile;

import android.content.ClipData;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.util.Log;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Share into Secapper from other apps (FR-FIL-07). Files sent with ACTION_SEND or
 * ACTION_SEND_MULTIPLE are copied into the app's cache under their display name; the web app
 * takes them with getShared(), encrypts and uploads them, then deletes the copies.
 */
@CapacitorPlugin(name = "ShareIn")
public class ShareInPlugin extends Plugin {

    private static final String TAG = "ShareIn";

    private final List<JSObject> pending = new ArrayList<>();
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    @Override
    public void load() {
        if (getActivity() != null) take(getActivity().getIntent());
    }

    @Override
    protected void handleOnNewIntent(Intent intent) {
        super.handleOnNewIntent(intent);
        take(intent);
    }

    /** Returns the files shared so far and forgets them. */
    @PluginMethod
    public void getShared(PluginCall call) {
        JSArray files = new JSArray();
        synchronized (pending) {
            for (JSObject f : pending) files.put(f);
            pending.clear();
        }
        JSObject ret = new JSObject();
        ret.put("files", files);
        call.resolve(ret);
    }

    @Override
    protected void handleOnDestroy() {
        io.shutdown();
        super.handleOnDestroy();
    }

    private void take(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (!Intent.ACTION_SEND.equals(action) && !Intent.ACTION_SEND_MULTIPLE.equals(action)) return;

        final List<Uri> uris = streamsOf(intent, action);
        final String type = intent.getType();
        final CharSequence text = uris.isEmpty() ? intent.getCharSequenceExtra(Intent.EXTRA_TEXT) : null;
        // Handled once: a later recreation of the activity must not add the same files again.
        intent.setAction(null);
        if (uris.isEmpty() && text == null) return;

        io.execute(() -> {
            List<JSObject> copied = new ArrayList<>();
            File dir = new File(getContext().getCacheDir(), "shared-in/" + System.currentTimeMillis());
            int n = 0;
            for (Uri uri : uris) {
                try {
                    JSObject f = copy(uri, type, new File(dir, String.valueOf(n++)));
                    if (f != null) copied.add(f);
                } catch (Exception e) {
                    Log.w(TAG, "Could not copy a shared file", e);
                }
            }
            if (text != null) {
                try {
                    copied.add(saveText(text.toString(), new File(dir, String.valueOf(n))));
                } catch (Exception e) {
                    Log.w(TAG, "Could not save shared text", e);
                }
            }
            if (copied.isEmpty()) return;
            synchronized (pending) {
                pending.addAll(copied);
            }
            JSArray files = new JSArray();
            for (JSObject f : copied) files.put(f);
            final JSObject data = new JSObject();
            data.put("files", files);
            main.post(() -> notifyListeners("shared", data, true));
        });
    }

    @SuppressWarnings("deprecation")
    private static List<Uri> streamsOf(Intent intent, String action) {
        List<Uri> uris = new ArrayList<>();
        if (Intent.ACTION_SEND.equals(action)) {
            Object one = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (one instanceof Uri) uris.add((Uri) one);
        } else {
            ArrayList<? extends android.os.Parcelable> many = intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
            if (many != null) {
                for (Object o : many) if (o instanceof Uri) uris.add((Uri) o);
            }
        }
        if (uris.isEmpty()) {
            // Some apps only put the files in the clip data.
            ClipData clip = intent.getClipData();
            if (clip != null) {
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri u = clip.getItemAt(i).getUri();
                    if (u != null) uris.add(u);
                }
            }
        }
        return uris;
    }

    private JSObject copy(Uri uri, String intentType, File dir) throws Exception {
        ContentResolver cr = getContext().getContentResolver();
        String name = null;
        long size = -1;
        try (Cursor c = cr.query(uri, new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE }, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                int si = c.getColumnIndex(OpenableColumns.SIZE);
                if (ni >= 0 && !c.isNull(ni)) name = c.getString(ni);
                if (si >= 0 && !c.isNull(si)) size = c.getLong(si);
            }
        } catch (Exception e) {
            // Not every provider answers the query; fall back to the path below.
        }
        if (name == null) name = uri.getLastPathSegment();
        name = safeName(name);

        String mime = cr.getType(uri);
        if (mime == null || mime.contains("*")) mime = intentType != null && !intentType.contains("*") ? intentType : "";

        if (!dir.mkdirs() && !dir.isDirectory()) throw new Exception("Cannot create " + dir);
        File out = new File(dir, name);
        long written = 0;
        try (InputStream in = cr.openInputStream(uri); OutputStream os = new FileOutputStream(out)) {
            if (in == null) return null;
            byte[] buf = new byte[64 * 1024];
            int r;
            while ((r = in.read(buf)) != -1) {
                os.write(buf, 0, r);
                written += r;
            }
        }
        JSObject f = new JSObject();
        f.put("name", name);
        f.put("path", out.getAbsolutePath());
        f.put("mimeType", mime);
        f.put("size", written > 0 || size < 0 ? written : size);
        return f;
    }

    private static JSObject saveText(String text, File dir) throws Exception {
        if (!dir.mkdirs() && !dir.isDirectory()) throw new Exception("Cannot create " + dir);
        File out = new File(dir, "Shared text.txt");
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        try (OutputStream os = new FileOutputStream(out)) {
            os.write(bytes);
        }
        JSObject f = new JSObject();
        f.put("name", out.getName());
        f.put("path", out.getAbsolutePath());
        f.put("mimeType", "text/plain");
        f.put("size", bytes.length);
        return f;
    }

    private static String safeName(String name) {
        if (name == null) name = "";
        name = name.replaceAll("[/\\\\:*?\"<>|\\p{Cntrl}]", "_").trim();
        if (name.isEmpty() || name.equals(".") || name.equals("..")) name = "Shared file";
        if (name.length() > 200) name = name.substring(name.length() - 200);
        return name;
    }
}
