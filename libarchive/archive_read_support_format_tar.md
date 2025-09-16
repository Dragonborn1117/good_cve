### BUG_Author:

Zhang Tianyi from Wuhan University

### Affected version:

libarchive <= 3.8.1(latest)

### Vendor:

libarchive

### Software:

https://www.libarchive.org/

### Vulnerability File:

archive_read_support_format_tar.c

### Description:

Libarchive is a Multi-format archive and compression library. The tar_read_header function in the archive_read_support_format_tar.c file of its implementation contains a denial service vulnerability.

Severity: High

In the tar_read_header function, an infinite loop occurs. Here,
```
h = __archive_read_ahead(a, 512, &bytes);
```
tries to read 512 bytes of data. When executing
```
switch (header->typeflag[0])
```
it enters the 'V' case. In that branch,
```
err2 = header_volume(a, tar, entry, h, unconsumed);
```
returns -20. However, this error does not cause an exit; instead, the function re-enters the loop again.

Corresponding critical code for handling the issue.

```
for (;;) {

		/* Find the next valid header record. */
		while (1) {
			...
			/* Read 512-byte header record */
			h = __archive_read_ahead(a, 512, &bytes);
			...
		/* Determine the format variant. */
		header = (const struct archive_entry_header_ustar *)h;
		switch(header->typeflag[0]) {
		...
		case 'V': /* GNU volume header */
			if (seen_headers & seen_V_header) {
				archive_set_error(&a->archive, ARCHIVE_ERRNO_MISC,
						  "Redundant 'V' header");
				err = err_combine(err, ARCHIVE_WARN);
			}
			seen_headers |= seen_V_header;
			a->archive.archive_format = ARCHIVE_FORMAT_TAR_GNUTAR;
			a->archive.archive_format_name = "GNU tar format";
			err2 = header_volume(a, tar, entry, h, unconsumed);
			break;
		...

		/* We're between headers ... */
		err = err_combine(err, err2);
		if (err == ARCHIVE_FATAL)
			return (err);
        ...
        }
	}
}
```

### GDB output:
```
(gdb) bt
#0  checksum (h=h@entry=0x555555630160, a=0x55555560ac20) at libarchive/archive_read_support_format_tar.c:1031
#1  0x0000555555594a70 in tar_read_header (unconsumed=0x7fffffffd870, entry=0x55555560b480, tar=0x55555560bc90, a=0x55555560ac20)
    at libarchive/archive_read_support_format_tar.c:798
#2  archive_read_format_tar_read_header (a=0x55555560ac20, entry=0x55555560b480) at libarchive/archive_read_support_format_tar.c:557
#3  0x000055555556b9d2 in _archive_read_next_header2 (_a=_a@entry=0x55555560ac20, entry=0x55555560b480) at libarchive/archive_read.c:640
#4  0x000055555556bb33 in _archive_read_next_header (_a=0x55555560ac20, entryp=0x7fffffffd938) at libarchive/archive_read.c:678
#5  0x00005555555600a6 in read_archive (bsdtar=bsdtar@entry=0x7fffffffd9f0, mode=mode@entry=120 'x', writer=writer@entry=0x5555556096e0) at tar/read.c:241
#6  0x000055555556082b in tar_mode_x (bsdtar=0x7fffffffd9f0) at tar/read.c:93
#7  0x000055555555e7ca in main (argc=<optimized out>, argv=<optimized out>) at tar/bsdtar.c:1011

```


### Poc file:

[poc_file](id_000003,src_008653,time_1472097862,execs_1395251107,op_havoc,rep_1)

### Environment:
```
gdb --args ./bsdtar -xOf id_000003,src_008653,time_1472097862,execs_1395251107,op_havoc,rep_1

bsdtar -xOf id_000003,src_008653,time_1472097862,execs_1395251107,op_havoc,rep_1
```
