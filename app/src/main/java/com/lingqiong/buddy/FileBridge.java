package com.lingqiong.buddy;

import android.content.Context;
import android.util.Base64;
import android.webkit.JavascriptInterface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * 普通权限文件桥接（java.io）。所有方法都是给 JS 调的。
 * 注意：只有标注 @JavascriptInterface 的方法才能被网页调用。
 */
public class FileBridge {
    private final Context context;
    public FileBridge(Context context) { this.context = context; }

    /**
     * [v2.10.0] 读文件。
     * 用 readLine 逐行拼回时会给每行补 "\n"，且末尾多一个换行 —— 对 JSON 无害
     * （JSON 解析会忽略尾部空白），但为保险起见保留原行为。
     */
    @JavascriptInterface
    public String readFile(String path) {
        try {
            File f = new File(path);
            if (!f.exists()) return "File not found: " + path;
            if (!f.canRead()) return "No read permission";
            return readAll(f);
        } catch (Exception e) { return "Read failed: " + e.getMessage(); }
    }

    private static String readAll(File f) throws Exception {
        StringBuilder sb = new StringBuilder();
        BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append("\n");
        } finally {
            try { br.close(); } catch (Throwable ignore) {}
        }
        return sb.toString();
    }

    /**
     * [v2.10.0] ★★ 原子写。
     *
     * 原来直接 `new FileOutputStream(f)` —— 会立刻把原文件截断为 0，
     * 然后才写内容。如果写入过程中进程被杀（用户「大退」/ 系统回收），
     * 文件就是半截 → JSON 解析失败 → 读不到 → 记忆全丢。
     *
     * 现在：先写 <path>.tmp → fsync → rename 覆盖。
     * rename 在同一文件系统是原子的：
     *   · 写到一半被杀 → 只有 .tmp 损坏，原文件完好
     *   · 写完才替换 → 读到的永远是完整文件
     */
    @JavascriptInterface
    public String writeFile(String path, String content) {
        File tmp = null;
        try {
            File f = new File(path);
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            tmp = new File(path + ".tmp");
            byte[] data = content.getBytes(StandardCharsets.UTF_8);
            FileOutputStream fos = new FileOutputStream(tmp);
            try {
                fos.write(data);
                fos.flush();
                try { fos.getFD().sync(); } catch (Throwable ignore) {}   // 确保落盘
            } finally {
                try { fos.close(); } catch (Throwable ignore) {}
            }
            // 原子替换
            if (!tmp.renameTo(f)) {
                // 某些文件系统 rename 覆盖失败 → 先删目标再 rename
                try { if (f.exists()) f.delete(); } catch (Throwable ignore) {}
                if (!tmp.renameTo(f)) {
                    // 最后的兜底：直接覆盖写（保证功能可用）
                    FileOutputStream fos2 = new FileOutputStream(f);
                    try { fos2.write(data); fos2.flush(); } finally { try { fos2.close(); } catch (Throwable ignore) {} }
                    try { tmp.delete(); } catch (Throwable ignore) {}
                    return "Write OK(fallback): " + path;
                }
            }
            return "Write OK: " + path;
        } catch (Exception e) {
            try { if (tmp != null && tmp.exists()) tmp.delete(); } catch (Throwable ignore) {}
            return "Write failed: " + e.getMessage();
        }
    }

    @JavascriptInterface
    public String readFileBase64(String path) {
        try {
            File f = new File(path);
            if (!f.exists()) return "";
            InputStream in = new FileInputStream(f);
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            in.close();
            return Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP);
        } catch (Exception e) { return ""; }
    }

    /** [v2.10.0] 同样走原子写（图片/音频等二进制） */
    @JavascriptInterface
    public String writeFileBase64(String path, String base64) {
        File tmp = null;
        try {
            File f = new File(path);
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            tmp = new File(path + ".tmp");
            byte[] data = Base64.decode(base64, Base64.DEFAULT);
            FileOutputStream fos = new FileOutputStream(tmp);
            try {
                fos.write(data);
                fos.flush();
                try { fos.getFD().sync(); } catch (Throwable ignore) {}
            } finally {
                try { fos.close(); } catch (Throwable ignore) {}
            }
            if (!tmp.renameTo(f)) {
                try { if (f.exists()) f.delete(); } catch (Throwable ignore) {}
                if (!tmp.renameTo(f)) {
                    FileOutputStream fos2 = new FileOutputStream(f);
                    try { fos2.write(data); fos2.flush(); } finally { try { fos2.close(); } catch (Throwable ignore) {} }
                    try { tmp.delete(); } catch (Throwable ignore) {}
                    return "Write OK(fallback): " + path;
                }
            }
            return "Write OK: " + path;
        } catch (Exception e) {
            try { if (tmp != null && tmp.exists()) tmp.delete(); } catch (Throwable ignore) {}
            return "Write failed: " + e.getMessage();
        }
    }

    @JavascriptInterface
    public String listDir(String path) {
        try {
            File dir = new File(path);
            if (!dir.exists()) return "Directory not found";
            if (!dir.isDirectory()) return "Not a directory";
            File[] files = dir.listFiles();
            if (files == null) return "Cannot list directory";
            StringBuilder sb = new StringBuilder();
            for (File f : files) {
                sb.append(f.isDirectory() ? "[DIR] " : "[FILE] ").append(f.getName());
                if (!f.isDirectory()) sb.append(" (").append(f.length()).append(" B)");
                sb.append("\n");
            }
            return sb.length() > 0 ? sb.toString() : "(empty)";
        } catch (Exception e) { return "List failed: " + e.getMessage(); }
    }

    /** 返回 JSON 数组，便于 JS 直接解析：[{name,isDir,size,mtime}] */
    @JavascriptInterface
    public String listDirJson(String path) {
        try {
            File dir = new File(path);
            if (!dir.exists() || !dir.isDirectory()) return "[]";
            File[] files = dir.listFiles();
            if (files == null) return "[]";
            JSONArray arr = new JSONArray();
            for (File f : files) {
                JSONObject o = new JSONObject();
                o.put("name", f.getName());
                o.put("isDir", f.isDirectory());
                o.put("size", f.isDirectory() ? 0 : f.length());
                o.put("mtime", f.lastModified());
                arr.put(o);
            }
            return arr.toString();
        } catch (Exception e) { return "[]"; }
    }

    @JavascriptInterface
    public String mkdirs(String path) {
        try {
            File f = new File(path);
            if (f.exists() && f.isDirectory()) return "OK: " + path;
            return f.mkdirs() ? "OK: " + path : "Mkdir failed";
        } catch (Exception e) { return "Mkdir failed: " + e.getMessage(); }
    }

    @JavascriptInterface
    public String copyFile(String src, String dest) {
        try {
            File s = new File(src);
            if (!s.exists()) return "Source not found: " + src;
            File d = new File(dest);
            if (d.isDirectory()) d = new File(d, s.getName());
            File parent = d.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            copyRecursive(s, d);
            return "Copy OK: " + d.getAbsolutePath();
        } catch (Exception e) { return "Copy failed: " + e.getMessage(); }
    }

    @JavascriptInterface
    public String moveFile(String src, String dest) {
        try {
            File s = new File(src);
            if (!s.exists()) return "Source not found: " + src;
            File d = new File(dest);
            if (d.isDirectory()) d = new File(d, s.getName());
            File parent = d.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            if (s.renameTo(d)) return "Move OK: " + d.getAbsolutePath();
            // 跨挂载点 rename 失败 → 复制后删源
            copyRecursive(s, d);
            deleteRecursive(s);
            return "Move OK(副本): " + d.getAbsolutePath();
        } catch (Exception e) { return "Move failed: " + e.getMessage(); }
    }

    @JavascriptInterface
    public String deleteFile(String path) {
        try {
            File f = new File(path);
            if (!f.exists()) return "File not found";
            boolean ok = deleteRecursive(f);
            return ok ? "Deleted: " + path : "Delete failed";
        } catch (Exception e) { return "Delete failed: " + e.getMessage(); }
    }

    @JavascriptInterface
    public boolean exists(String path) { return new File(path).exists(); }

    @JavascriptInterface
    public boolean isDirectory(String path) { return new File(path).isDirectory(); }

    /* ==================== 内部工具 ==================== */

    private static void copyRecursive(File src, File dst) throws Exception {
        if (src.isDirectory()) {
            if (!dst.exists()) dst.mkdirs();
            File[] children = src.listFiles();
            if (children != null) for (File c : children) copyRecursive(c, new File(dst, c.getName()));
        } else {
            File parent = dst.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            FileInputStream in = new FileInputStream(src);
            FileOutputStream out = new FileOutputStream(dst);
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            in.close();
            out.close();
        }
    }

    private static boolean deleteRecursive(File f) {
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) for (File c : children) deleteRecursive(c);
        }
        return f.delete();
    }
}
