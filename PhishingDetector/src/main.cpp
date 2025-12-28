#include "MainWindow.h"
#include <QApplication>

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    
    // Set application style
    app.setStyle("Fusion");

    MainWindow w;
    w.show();

    return app.exec();
}
