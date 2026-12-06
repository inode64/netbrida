package dgs1210

import "testing"

// The scripts of this firmware write their variables with or without a space before the equals sign, as
// SNTPTimeZone.js does: both must give the images, or firmware could not tell which one is free.
func TestParseImagesTakesBothSpellings(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"var Multi_Image = ['*c1','6.33.004'];\nvar Multi_Image2 = ['2','6.32.008'];\n" +
			"var Boot_Up_Image = 1;\nvar Boot_Up_Config = 2;\n",
		"var Multi_Image= ['*c1','6.33.004'];\nvar Multi_Image2= ['2','6.32.008'];\n" +
			"var Boot_Up_Image= 1;\nvar Boot_Up_Config= 2;\n",
	} {
		images := parseImages(text)
		if images.Flags != [2]string{"*c1", "2"} || images.Versions != [2]string{"6.33.004", "6.32.008"} ||
			images.BootImage != "1" || images.BootConfig != "2" || len(images.Lines) != 4 {
			t.Errorf("parseImages(%q) = %+v", text, images)
		}
	}
}
