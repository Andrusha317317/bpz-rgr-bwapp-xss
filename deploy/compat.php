<?php
// Сумісність bWAPP (писався під PHP 5) з PHP 8.x.
// Підключається через auto_prepend_file, сам код застосунку не змінює.
mysqli_report(MYSQLI_REPORT_OFF);
error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE & ~E_WARNING);
