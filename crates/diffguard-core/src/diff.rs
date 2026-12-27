//! Unified `git diff` parser with exact added/removed line tracking.

/// Classification of a single line inside a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Context,
    Added,
    Removed,
}

/// A parsed line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: LineKind,
    pub old_lineno: Option<usize>,
    pub new_lineno: Option<usize>,
    pub content: String,
}

/// A unified diff hunk (`@@ -old_start,old_count +new_start,new_count @@`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub header: String,
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub lines: Vec<DiffLine>,
}

/// All parsed changes for a single file in a unified diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    pub display_path: String,
    pub is_new_file: bool,
    pub is_deleted_file: bool,
    pub is_binary: bool,
    pub added_lines_count: usize,
    pub removed_lines_count: usize,
    pub hunks: Vec<DiffHunk>,
}

/// Parses a standard unified `git diff` patch into a list of [`FileDiff`] entries.
pub fn parse_unified_diff(diff_text: &str) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = Vec::new();
    let mut current_file: Option<FileDiff> = None;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut old_line_cursor: usize = 0;
    let mut new_line_cursor: usize = 0;

    let raw_lines: Vec<&str> = diff_text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let mut idx = 0;
    while idx < raw_lines.len() {
        let line = raw_lines[idx];

        // 1. Start of a `diff --git a/... b/...` block
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_hunk(&mut current_file, &mut current_hunk);
            if let Some(file) = current_file.take() {
                files.push(file);
            }
            let (old_p, new_p) = parse_git_diff_header_paths(rest);
            let display = new_p
                .clone()
                .or_else(|| old_p.clone())
                .unwrap_or_else(|| "unknown".to_string());
            current_file = Some(FileDiff {
                old_path: old_p,
                new_path: new_p,
                display_path: display,
                is_new_file: false,
                is_deleted_file: false,
                is_binary: false,
                added_lines_count: 0,
                removed_lines_count: 0,
                hunks: Vec::new(),
            });
            idx += 1;
            continue;
        }

        // 2. When outside a hunk (or at a new file header in plain unified diff without `diff --git`)
        if line.starts_with("--- ") && (current_hunk.is_none() || next_line_is_plus_header(&raw_lines, idx)) {
            // If we already had a file with hunks and no `diff --git` preceded this `--- `, start a new file
            if current_file.as_ref().is_some_and(|f| !f.hunks.is_empty() || current_hunk.is_some()) {
                flush_hunk(&mut current_file, &mut current_hunk);
                if let Some(file) = current_file.take() {
                    files.push(file);
                }
            }
            let old_raw = line.strip_prefix("--- ").unwrap_or("").trim();
            let parsed_old = normalize_diff_path(old_raw);
            let file = current_file.get_or_insert_with(|| FileDiff {
                old_path: None,
                new_path: None,
                display_path: parsed_old
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string()),
                is_new_file: false,
                is_deleted_file: false,
                is_binary: false,
                added_lines_count: 0,
                removed_lines_count: 0,
                hunks: Vec::new(),
            });
            if parsed_old.is_none() {
                file.is_new_file = true;
            }
            file.old_path = parsed_old;
            idx += 1;
            continue;
        }

        if line.starts_with("+++ ") && current_hunk.is_none() {
            let new_raw = line.strip_prefix("+++ ").unwrap_or("").trim();
            let parsed_new = normalize_diff_path(new_raw);
            let file = current_file.get_or_insert_with(|| FileDiff {
                old_path: None,
                new_path: None,
                display_path: "unknown".to_string(),
                is_new_file: false,
                is_deleted_file: false,
                is_binary: false,
                added_lines_count: 0,
                removed_lines_count: 0,
                hunks: Vec::new(),
            });
            if parsed_new.is_none() {
                file.is_deleted_file = true;
            }
            if let Some(ref p) = parsed_new {
                file.display_path = p.clone();
            } else if let Some(ref old_p) = file.old_path {
                file.display_path = old_p.clone();
            }
            file.new_path = parsed_new;
            idx += 1;
            continue;
        }

        // 3. Hunk header `@@ -a,b +c,d @@`
        if line.starts_with("@@ ") {
            if let Some((old_start, old_count, new_start, new_count)) = parse_hunk_header(line) {
                flush_hunk(&mut current_file, &mut current_hunk);
                if current_file.is_none() {
                    current_file = Some(FileDiff {
                        old_path: None,
                        new_path: None,
                        display_path: "unknown".to_string(),
                        is_new_file: false,
                        is_deleted_file: false,
                        is_binary: false,
                        added_lines_count: 0,
                        removed_lines_count: 0,
                        hunks: Vec::new(),
                    });
                }
                old_line_cursor = old_start;
                new_line_cursor = new_start;
                current_hunk = Some(DiffHunk {
                    header: line.to_string(),
                    old_start,
                    old_count,
                    new_start,
                    new_count,
                    added_count: 0,
                    removed_count: 0,
                    lines: Vec::new(),
                });
                idx += 1;
                continue;
            }
        }

        // 4. File metadata lines when outside a hunk
        if current_hunk.is_none() {
            if let Some(ref mut file) = current_file {
                if line.starts_with("new file mode ") {
                    file.is_new_file = true;
                } else if line.starts_with("deleted file mode ") {
                    file.is_deleted_file = true;
                } else if line.starts_with("Binary files ") || line.starts_with("GIT binary patch")
                {
                    file.is_binary = true;
                } else if let Some(renamed_from) = line.strip_prefix("rename from ") {
                    file.old_path = Some(unquote_path(renamed_from.trim()));
                } else if let Some(renamed_to) = line.strip_prefix("rename to ") {
                    let clean = unquote_path(renamed_to.trim());
                    file.display_path = clean.clone();
                    file.new_path = Some(clean);
                }
            }
            idx += 1;
            continue;
        }

        // 5. Inside an active hunk
        if let Some(ref mut hunk) = current_hunk {
            if let Some(added_text) = line.strip_prefix('+') {
                let lineno = new_line_cursor;
                new_line_cursor += 1;
                hunk.added_count += 1;
                hunk.lines.push(DiffLine {
                    kind: LineKind::Added,
                    old_lineno: None,
                    new_lineno: Some(lineno),
                    content: added_text.to_string(),
                });
            } else if let Some(removed_text) = line.strip_prefix('-') {
                let lineno = old_line_cursor;
                old_line_cursor += 1;
                hunk.removed_count += 1;
                hunk.lines.push(DiffLine {
                    kind: LineKind::Removed,
                    old_lineno: Some(lineno),
                    new_lineno: None,
                    content: removed_text.to_string(),
                });
            } else if let Some(ctx_text) = line.strip_prefix(' ') {
                let old_no = old_line_cursor;
                let new_no = new_line_cursor;
                old_line_cursor += 1;
                new_line_cursor += 1;
                hunk.lines.push(DiffLine {
                    kind: LineKind::Context,
                    old_lineno: Some(old_no),
                    new_lineno: Some(new_no),
                    content: ctx_text.to_string(),
                });
            } else if line.starts_with('\\') {
                // `\ No newline at end of file` — skip without advancing line numbers
            } else if line.is_empty() && idx + 1 == raw_lines.len() {
                // Trailing newline at end of diff stream
            } else if line.is_empty() {
                // Some diff tools omit the leading space on empty context lines
                let old_no = old_line_cursor;
                let new_no = new_line_cursor;
                old_line_cursor += 1;
                new_line_cursor += 1;
                hunk.lines.push(DiffLine {
                    kind: LineKind::Context,
                    old_lineno: Some(old_no),
                    new_lineno: Some(new_no),
                    content: String::new(),
                });
            }
        }

        idx += 1;
    }

    flush_hunk(&mut current_file, &mut current_hunk);
    if let Some(file) = current_file {
        files.push(file);
    }

    files
}

/// Synthesizes a [`FileDiff`] representing a newly written source file so `check_code`
/// runs through the exact same rule pipeline with exact line numbers (`1..=N`).
pub fn synthesize_new_file_diff(file_path: &str, content: &str) -> FileDiff {
    let clean_path = file_path.trim().trim_start_matches("./").to_string();
    let raw_lines: Vec<&str> = if content.is_empty() {
        Vec::new()
    } else {
        let mut split: Vec<&str> = content
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        if content.ends_with('\n') {
            split.pop();
        }
        split
    };

    let count = raw_lines.len();
    let lines: Vec<DiffLine> = raw_lines
        .into_iter()
        .enumerate()
        .map(|(i, text)| DiffLine {
            kind: LineKind::Added,
            old_lineno: None,
            new_lineno: Some(i + 1),
            content: text.to_string(),
        })
        .collect();

    let hunk = DiffHunk {
        header: format!("@@ -0,0 +1,{count} @@"),
        old_start: 0,
        old_count: 0,
        new_start: 1,
        new_count: count,
        added_count: count,
        removed_count: 0,
        lines,
    };

    FileDiff {
        old_path: None,
        new_path: Some(clean_path.clone()),
        display_path: clean_path,
        is_new_file: true,
        is_deleted_file: false,
        is_binary: false,
        added_lines_count: count,
        removed_lines_count: 0,
        hunks: if count == 0 { Vec::new() } else { vec![hunk] },
    }
}

fn next_line_is_plus_header(lines: &[&str], idx: usize) -> bool {
    lines.get(idx + 1).is_some_and(|next| next.starts_with("+++ "))
}

fn flush_hunk(current_file: &mut Option<FileDiff>, current_hunk: &mut Option<DiffHunk>) {
    if let (Some(file), Some(hunk)) = (current_file.as_mut(), current_hunk.take()) {
        file.added_lines_count += hunk.added_count;
        file.removed_lines_count += hunk.removed_count;
        file.hunks.push(hunk);
    }
}

fn unquote_path(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        s.to_string()
    }
}

fn normalize_diff_path(raw: &str) -> Option<String> {
    // Strip optional trailing timestamp separated by tab
    let without_ts = raw.split('\t').next().unwrap_or(raw).trim();
    let unquoted = unquote_path(without_ts);
    if unquoted == "/dev/null" || unquoted == "dev/null" {
        return None;
    }
    if let Some(stripped) = unquoted
        .strip_prefix("a/")
        .or_else(|| unquoted.strip_prefix("b/"))
    {
        Some(stripped.to_string())
    } else {
        Some(unquoted)
    }
}

fn parse_git_diff_header_paths(rest: &str) -> (Option<String>, Option<String>) {
    let trimmed = rest.trim();
    if trimmed.starts_with('"') {
        // Quoted paths: "a/foo bar" "b/foo bar"
        let mut parts = Vec::new();
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i < bytes.len() && parts.len() < 2 {
            while i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'"' {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                parts.push(&trimmed[start..i]);
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b' ' {
                    i += 1;
                }
                parts.push(&trimmed[start..i]);
            }
        }
        if parts.len() == 2 {
            return (normalize_diff_path(parts[0]), normalize_diff_path(parts[1]));
        }
    }

    // Standard unquoted `a/path b/path`
    if let Some(b_idx) = trimmed.find(" b/") {
        let left = &trimmed[..b_idx];
        let right = &trimmed[b_idx + 1..];
        return (normalize_diff_path(left), normalize_diff_path(right));
    }

    let mut split = trimmed.splitn(2, ' ');
    let first = split.next().and_then(normalize_diff_path);
    let second = split.next().and_then(normalize_diff_path);
    (first, second)
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@...`
    let after_open = line.strip_prefix("@@ ")?;
    let end_markers = after_open.find(" @@")?;
    let range_part = &after_open[..end_markers];
    let mut parts = range_part.split_whitespace();
    let old_spec = parts.next()?.strip_prefix('-')?;
    let new_spec = parts.next()?.strip_prefix('+')?;
    let (old_start, old_count) = parse_range_pair(old_spec)?;
    let (new_start, new_count) = parse_range_pair(new_spec)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_range_pair(spec: &str) -> Option<(usize, usize)> {
    if let Some((start_s, count_s)) = spec.split_once(',') {
        let start = start_s.parse::<usize>().ok()?;
        let count = count_s.parse::<usize>().ok()?;
        Some((start, count))
    } else {
        let start = spec.parse::<usize>().ok()?;
        Some((start, 1))
    }
}
