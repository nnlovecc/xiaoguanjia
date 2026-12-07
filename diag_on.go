//go:build diagnostic

package main

import (
	"bufio"
	"fmt"
	"os"
)

const diagnostic = true

func diagPause() {
	fmt.Println()
	fmt.Println("诊断版：窗口已保留，按回车关闭。")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
